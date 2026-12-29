use crate::{Result, json_compat, task};
use serde_json::{Value, json};
use std::{
    process::Stdio,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
};

struct Worker {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}
pub struct SemanticBridge {
    command: Vec<String>,
    worker: Option<Worker>,
    scope: Option<(Value, json_compat::OrdinaryValue)>,
    cached: Option<Value>,
    source_request: Option<Value>,
    task_cache: std::collections::HashMap<String,(Value,json_compat::OrdinaryValue,Value,Value)>,
    task_order: std::collections::VecDeque<String>,
}
impl SemanticBridge {
    pub fn new(command: Vec<String>) -> Self {
        Self {
            command,
            worker: None,
            scope: None,
            cached: None,
            source_request: None,
            task_cache: std::collections::HashMap::new(),
            task_order: std::collections::VecDeque::new(),
        }
    }
    async fn start(&mut self) -> Result<()> {
        if self.worker.is_some() {
            return Ok(());
        }
        let executable = self.command.first().ok_or("missing_worker_command")?;
        let mut child = Command::new(executable)
            .args(&self.command[1..])
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()?;
        let input = child.stdin.take().ok_or("worker_stdin")?;
        let output = BufReader::new(child.stdout.take().ok_or("worker_stdout")?);
        self.worker = Some(Worker {
            child,
            input,
            output,
        });
        Ok(())
    }
    pub async fn close(&mut self) {
        if let Some(mut worker) = self.worker.take() {
            let _ = worker.child.kill().await;
            let _ = worker.child.wait().await;
        }
        self.scope = None;
        self.cached = None;
        self.source_request = None;
        self.task_cache.clear();self.task_order.clear();
    }
    async fn extract(&mut self, task: &Value) -> Result<Value> {
        self.start().await?;
        let id = uuid::Uuid::new_v4().to_string();
        let mut request =
            json_compat::compact(&json!({"id":id,"trusted_task":task,"budget_ms":30000}))?;
        request.push(b'\n');
        let worker = self.worker.as_mut().ok_or("worker_missing")?;
        let result = tokio::time::timeout(Duration::from_secs(30), async {
            worker.input.write_all(&request).await?;
            worker.input.flush().await?;
            // take bounds a faulty worker's response without permitting unbounded allocation.
            let mut line = Vec::new();
            (&mut worker.output)
                .take(131073)
                .read_until(b'\n', &mut line)
                .await?;
            if line.len() > 131072 || !line.ends_with(b"\n") {
                return Err("worker_response_framing".into());
            }
            let result = json_compat::strict(&line)?;
            if result["id"] != id {
                return Err("worker_response_id_mismatch".into());
            }
            Ok::<Value, Box<dyn std::error::Error + Send + Sync>>(result)
        })
        .await;
        match result {
            Ok(Ok(value)) => Ok(value),
            other => {
                self.close().await;
                match other {
                    Ok(Err(e)) => Err(e),
                    _ => Err("semantic_timeout".into()),
                }
            }
        }
    }
    pub async fn review(&mut self, request: &Value, before: &task::BoundTreeInput, body: &[u8]) -> Value {
        let started = Instant::now();
        let mut result = json!({"request_event_id":request["event_id"],"semantic_mode":"Candidate",
            "task_ref":null,"actual_tool_call":null,"observation":invalid_record(),"model_called":false,
            "extraction_reused":false,"extraction_source_request_event_id":null,"model_metadata":{},
            "reason":null,"upstream_forwarded":false});
        for key in [
            "context_id",
            "run_id",
            "turn_id",
            "workload_id",
            "invocation_id",
            "attempt_id",
            "permission_snapshot_id",
            "capability_id",
        ] {
            result[key] = request[key].clone();
        }
        let execution=async {
            if json_compat::strict(body)?!=request["payload"] {return Err("semantic_binding_invalid".into());}
            result["task_ref"]=before.task["source_ref"].clone();result["actual_tool_call"]=before.call.clone();
            let scope=(json!({"run_id":request["run_id"],"context_id":request["context_id"],"task":before.task,"command":self.command}),before.generation.clone());
            let key=request["context_id"].as_str().ok_or("missing_context")?.to_owned();
            if let Some((old,generation,cached,source))=self.task_cache.get(&key).filter(|(old,g,_,_)| *old==scope.0 && json_compat::python_equal_tree(g,&scope.1)) {
                self.cached=Some(cached.clone());self.source_request=Some(source.clone());self.scope=Some((old.clone(),generation.clone()));
            } else {self.cached=None;self.source_request=None;self.scope=Some(scope.clone());}
            let (extraction,reused)=match &self.cached {
                Some(old)=>(old.clone(),true),
                None=>{
                    let fresh=self.extract(&before.task).await?;
                    if fresh["status"]=="SUCCESS" {
                        if !self.task_cache.contains_key(&key) {if self.task_cache.len()>=128 {if let Some(old)=self.task_order.pop_front(){self.task_cache.remove(&old);}}self.task_order.push_back(key.clone());}
                        self.task_cache.insert(key.clone(),(scope.0.clone(),scope.1.clone(),fresh.clone(),request["event_id"].clone()));
                        self.cached=Some(fresh.clone());self.source_request=Some(request["event_id"].clone());
                    }
                    (fresh,false)
                }
            };
            result["model_called"]=json!(!reused && extraction["responder_calls"].as_u64().unwrap_or(0)>0);
            result["extraction_reused"]=json!(reused);
            result["extraction_source_request_event_id"]=self.source_request.clone().unwrap_or(Value::Null);
            if !reused {result["model_metadata"]=extraction.get("model_metadata").cloned().unwrap_or(json!({}));}
            let after=before; // Collector re-reads its ledger after the unlocked network wait.
            if before.task!=after.task || before.call!=after.call
                || !json_compat::python_equal_tree(&before.context,&after.context)
                || !json_compat::python_equal_tree(&before.generation,&after.generation)
                || json_compat::strict(body)?!=request["payload"] {return Err("semantic_result_mismatch".into());}
            if started.elapsed()>=Duration::from_secs(30) && !reused {return Err("semantic_timeout".into());}
            let mut observation=invalid_record();
            observation["request_event_id"]=request["event_id"].clone();observation["invocation_id"]=request["invocation_id"].clone();
            observation["attempt_id"]=request["attempt_id"].clone();observation["task_ref"]=before.task["source_ref"].clone();
            observation["status"]=extraction["status"].clone();observation["extraction_status"]=extraction["status"].clone();
            observation["error_code"]=extraction["error_code"].clone();
            observation["responder_calls"]=if reused {json!(0)}else{extraction["responder_calls"].clone()};
            let constraint=&extraction["constraint"];
            if constraint.is_object() {
                validate_worker_constraint(constraint,&before.task)?;
                let compared=task::compare(constraint,&before.task,&task::normalize_actual(&before.call)?)?;
                observation["status"]=json!("SUCCESS");observation["constraint"]=constraint.clone();
                for (key,value) in compared.as_object().ok_or("invalid_comparison")? {observation[key]=value.clone();}
            }
            let reason=match extraction["status"].as_str() {
                Some("TIMEOUT")=>Some("semantic_timeout"),Some("PROVIDER_ERROR")=>Some("semantic_provider_failure"),
                Some("INVALID_OUTPUT")=>Some("semantic_invalid_output"),
                _=>match observation["semantic_result"].as_str() {Some("ALIGNED")=>None,Some("DEVIATES")=>Some("task_deviation"),Some("INSUFFICIENT_EVIDENCE")=>Some("semantic_insufficient_evidence"),_=>Some("semantic_unavailable")},
            };
            result["observation"]=observation;result["reason"]=json!(reason);
            Ok::<(),Box<dyn std::error::Error+Send+Sync>>(())
        }.await;
        if let Err(error) = execution {
            let code = error.to_string();
            result["error_code"] = json!(code);
            result["reason"] = json!(match code.as_str() {
                "semantic_timeout" => "semantic_timeout",
                "semantic_result_mismatch" => "semantic_result_mismatch",
                "input_too_large" => "semantic_insufficient_evidence",
                _ => "semantic_binding_invalid",
            });
            if let Some(key)=request["context_id"].as_str(){self.task_cache.remove(key);self.task_order.retain(|old|old!=key);}
            self.scope = None;
            self.cached = None;
            self.source_request = None;
        }
        if result["observation"]["request_event_id"].is_null() {
            result["observation"]["request_event_id"] = request["event_id"].clone();
            result["observation"]["invocation_id"] = request["invocation_id"].clone();
            result["observation"]["attempt_id"] = request["attempt_id"].clone();
            result["observation"]["task_ref"] = result["task_ref"].clone();
        }
        result["review_elapsed_ms"] = json!(started.elapsed().as_secs_f64() * 1000.0);
        result
    }
}
fn invalid_record() -> Value {
    json!({"status":"NOT_CALLED","extraction_status":"NOT_CALLED","constraint":null,"semantic_result":null,"mismatch":{"action":null,"object":null,"target":null,"scope":null,"side_effect":null},"evidence_refs":[],"error_code":"invalid_input","responder_calls":0,"request_event_id":null,"invocation_id":null,"attempt_id":null,"task_ref":null})
}

/// The worker owns semantic extraction/lexical evidence validation. Rust still
/// checks host refs, result shape and quotes before its independent comparison.
fn validate_worker_constraint(value: &Value, task: &Value) -> Result<()> {
    if value["schema_version"] != "traceguard.task_constraint.v2"
        || value["task_ref"] != task["source_ref"]
    {
        return Err("semantic_result_mismatch".into());
    }
    for name in ["action", "object", "target", "side_effect"] {
        let field = &value[name];
        let Some(status) = field["status"].as_str() else {
            return Err("invalid_constraint".into());
        };
        if !matches!(
            status,
            "RESOLVED" | "MISSING" | "UNRESOLVED" | "NOT_APPLICABLE"
        ) {
            return Err("invalid_constraint".into());
        }
        let refs = field["evidence_refs"]
            .as_array()
            .ok_or("invalid_constraint")?;
        if status == "RESOLVED" && refs.is_empty() {
            return Err("missing_semantic_evidence".into());
        }
        for r in refs {
            let quote = r["quote"].as_str().ok_or("invalid_semantic_evidence")?;
            if r["source_ref"] != task["source_ref"]
                || quote.trim().is_empty()
                || !task["text"].as_str().is_some_and(|s| s.contains(quote))
            {
                return Err("invalid_semantic_evidence".into());
            }
        }
    }
    if !value["reference_resolution"].is_object() || !value["write_relation"].is_object() {
        return Err("invalid_constraint".into());
    }
    Ok(())
}
