//! Append-only trusted records. Indexes own row numbers, never execution permits.
use crate::json_compat::{
    OrdinaryJsonError, OrdinaryJsonErrorKind, OrdinaryValue as Tree, python_equal_tree,
};
use crate::{
    Result, json_compat,
    types::{new_id, now, monotonic_ns, clock_boot_id},
};
use serde_json::{Value, json};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::{
    collections::{HashMap, HashSet},
    fs::{File, Metadata, OpenOptions},
    io::{BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::PathBuf,
};

struct Row {
    value: Tree,
    offset: u64,
    raw: Vec<u8>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp {
    key: (u64, u64),
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}
impl Stamp {
    fn from(m: &Metadata) -> Self {
        #[cfg(unix)]
        {
            Self {
                key: (m.dev(), m.ino()),
                size: m.len(),
                modified: (m.mtime(), m.mtime_nsec()),
                changed: (m.ctime(), m.ctime_nsec()),
            }
        }
        #[cfg(not(unix))]
        {
            let t = m
                .modified()
                .ok()
                .and_then(|v| v.duration_since(std::time::UNIX_EPOCH).ok())
                .unwrap_or_default();
            Self {
                key: (0, 0),
                size: m.len(),
                modified: (t.as_secs() as i64, t.subsec_nanos() as i64),
                changed: (0, 0),
            }
        }
    }
}
#[derive(Default)]
pub struct Ledger {
    pub path: PathBuf,
    stamp: Option<Stamp>,
    offset: u64,
    rows: Vec<Row>,
    contexts: HashMap<(String, String), usize>,
    first_contexts: HashMap<String, usize>,
    generations: HashMap<String, usize>,
    invocations: HashMap<String, usize>,
    roots: HashMap<(String, String), Vec<usize>>,
    projection_contexts: HashMap<String, Vec<usize>>,
    projection_invocations: HashMap<String, Vec<usize>>,
    projection_attempts: HashMap<String, Vec<usize>>,
    projection_events: HashMap<String, Vec<usize>>,
    data_origins: HashMap<String, usize>,
    source_origins: HashMap<String, (crate::security::DataOrigin, Vec<usize>)>,
    source_overflow: bool,
}
fn s(v: &Tree, k: &str) -> Option<String> {
    v.get(k).and_then(Tree::as_scalar_str)
}
fn field<'a>(v: &'a Tree, k: &str) -> &'a Tree {
    v.get(k).unwrap_or(&Tree::Null)
}
fn required(v: &Tree, k: &str) -> Result<Tree> {
    v.get(k)
        .cloned()
        .ok_or_else(|| format!("trusted record missing {k}").into())
}
fn is(v: &Tree, k: &str, want: &str) -> bool {
    s(v, k).as_deref() == Some(want)
}
fn add(map: &mut HashMap<String, Vec<usize>>, key: Option<String>, i: usize) {
    if let Some(k) = key {
        map.entry(k).or_default().push(i)
    }
}
fn values(rows: Vec<Tree>) -> Result<Vec<Value>> {
    rows.iter().map(Tree::to_value).collect()
}
impl Ledger {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            ..Self::default()
        }
    }
    /// Recover the existing index before the service starts accepting requests.
    pub(crate) fn preload(&mut self) -> Result<()> {
        self.sync()
    }
    fn clear(&mut self) {
        let path = self.path.clone();
        *self = Self::new(path);
    }
    fn index(&mut self, value: Tree, offset: u64, raw: Vec<u8>) {
        let i = self.rows.len();
        add(&mut self.projection_events, s(&value, "event_id"), i);
        match s(&value, "kind").as_deref() {
            Some("context") => {
                let r = field(&value, "ref");
                add(&mut self.projection_contexts, s(r, "context_id"), i);
                if let (Some(c), Some(w)) = (s(r, "context_id"), s(r, "workload_id")) {
                    self.contexts.insert((c.clone(), w), i);
                    self.first_contexts.entry(c).or_insert(i);
                }
            }
            Some("permission_generation") if s(&value, "context_id").is_some() => {
                if let Some(c) = s(&value, "context_id") {
                    self.generations.insert(c, i);
                }
            }
            Some("invocation") if s(&value, "invocation_id").is_some() => {
                if let Some(id) = s(&value, "invocation_id") {
                    add(&mut self.projection_invocations, Some(id.clone()), i);
                    self.invocations.entry(id).or_insert(i);
                    if field(&value, "parent_invocation_id").is_null()
                        && is(&value, "capability_id", "agent.run")
                    {
                        if let (Some(c), Some(w)) =
                            (s(&value, "context_id"), s(&value, "workload_id"))
                        {
                            self.roots.entry((c, w)).or_default().push(i);
                        }
                    }
                }
            }
            Some("data_origin") => {
                if let Some(cid)=s(&value,"context_id") {
                    self.data_origins.insert(cid.clone(),i);
                    // Recover both old per-context and new cumulative source records.
                    // No expiry/eviction: exhaustion remains a durable conservative state.
                    if let Some(context)=self.first_contexts.get(&cid).map(|n|&self.rows[*n].value) {
                        let workload=s(field(context,"ref"),"workload_id");
                        if let (Some(workload),Ok(principal),Ok(raw))=(workload,field(context,"principal").to_value(),field(&value,"origin").to_value()) {
                            if is(context,"principal_status","VALID") {
                                if let Some(key)=crate::security::source_scope(&principal,&workload) {
                                    if self.source_origins.len()<4096 || self.source_origins.contains_key(&key) {
                                        let entry=self.source_origins.entry(key).or_default();
                                        match serde_json::from_value::<crate::security::DataOrigin>(raw) {
                                            Ok(origin) if crate::security::source_scope(&origin.principal,&workload)==crate::security::source_scope(&principal,&workload)=> {
                                                entry.0.merge(&origin);
                                                if field(&value,"source_cumulative")==&Tree::Bool(true) {entry.1.clear();}
                                            },
                                            _=>entry.0.incomplete=true,
                                        }
                                        if entry.1.len()<512 {entry.1.push(i);} else {entry.0.incomplete=true;}
                                    } else {self.source_overflow=true;}
                                }
                            }
                        }
                    }
                }
            }
            Some("attempt") if s(&value, "attempt_id").is_some() => {
                add(&mut self.projection_attempts, s(&value, "attempt_id"), i)
            }
            _ => {
                if is(&value, "channel", "agent")
                    && is(&value, "direction", "request")
                    && is(&value, "operation", "run")
                {
                    add(&mut self.projection_contexts, s(&value, "context_id"), i);
                }
            }
        }
        self.rows.push(Row { value, offset, raw });
    }
    fn sync(&mut self) -> Result<()> {
        let mut file = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.clear();
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        };
        // Cooperating writers publish one complete record before readers inspect its tail.
        file.lock_shared()?;
        let stamp = Stamp::from(&file.metadata()?);
        if let Some(old) = self.stamp {
            // ctime catches equal-length in-place edits even when mtime is restored.
            if old.key != stamp.key
                || stamp.size < old.size
                || (old.size == stamp.size
                    && (old.modified != stamp.modified || old.changed != stamp.changed))
            {
                self.clear();
            } else if old == stamp {
                return Ok(());
            }
        }
        file.seek(SeekFrom::Start(self.offset))?;
        let mut reader = BufReader::new(file.take(stamp.size - self.offset));
        while self.offset < stamp.size {
            let mut raw = Vec::new();
            reader.read_until(b'\n', &mut raw)?;
            if raw.last() != Some(&b'\n') {
                break;
            }
            let offset = self.offset;
            self.offset += raw.len() as u64;
            match json_compat::ordinary_tree(&raw) {
                Ok(value) if matches!(value, Tree::Object(_)) => self.index(value, offset, raw),
                Ok(_) => {}
                Err(error) => {
                    let skip = error.downcast_ref::<OrdinaryJsonError>().is_some_and(|e| {
                        matches!(
                            e.kind,
                            OrdinaryJsonErrorKind::Syntax | OrdinaryJsonErrorKind::Encoding
                        )
                    });
                    if !skip {
                        self.clear();
                        return Err(error);
                    }
                }
            }
        }
        self.stamp = Some(stamp);
        Ok(())
    }
    fn verify(&mut self, indices: &[usize]) -> Result<bool> {
        if indices.is_empty() {
            return Ok(true);
        }
        let mut file = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.clear();
                return Ok(false);
            }
            Err(e) => return Err(e.into()),
        };
        if self.stamp.map(|v| v.key) != Some(Stamp::from(&file.metadata()?).key) {
            self.clear();
            self.sync()?;
            return Ok(false);
        }
        for &i in indices {
            let row = &self.rows[i];
            file.seek(SeekFrom::Start(row.offset))?;
            let mut raw = vec![0; row.raw.len()];
            if file.read_exact(&mut raw).is_err() || raw != row.raw {
                self.clear();
                self.sync()?;
                return Ok(false);
            }
        }
        Ok(true)
    }
    /// Full ordinary JSON rows, detached from the indexed state.
    pub fn records_tree(&mut self) -> Result<Vec<Tree>> {
        self.sync()?;
        let ids = (0..self.rows.len()).collect::<Vec<_>>();
        self.verify(&ids)?;
        Ok(self.rows.iter().map(|r| r.value.clone()).collect())
    }
    /// Finite scalar-Unicode compatibility API. Extended fields cause an error, never omission.
    pub fn records(&mut self) -> Result<Vec<Value>> {
        values(self.records_tree()?)
    }
    pub fn append_tree(&mut self, row: Tree) -> Result<Tree> {
        self.sync()?;
        if self.offset != self.stamp.map(|s| s.size).unwrap_or(0) {
            return Err("incomplete trusted record".into());
        }
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?
            }
        }
        let mut raw = json_compat::compact_tree(&row, true)?;
        raw.push(b'\n');
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        f.lock()?;
        f.write_all(&raw)?;
        Ok(row)
    }
    pub fn append(&mut self, row: Value) -> Result<Value> {
        self.append_tree(Tree::from_value(&row)?)?.to_value()
    }
    pub fn create_context_tree(
        &mut self,
        run_id: &str,
        workload_id: &str,
        principal: Tree,
    ) -> Result<Tree> {
        self.create_task_context_tree(run_id, workload_id, principal, None)
    }
    pub fn create_task_context_tree(
        &mut self,
        run_id: &str,
        workload_id: &str,
        principal: Tree,
        relation_binding: Option<Tree>,
    ) -> Result<Tree> {
        if !matches!(principal, Tree::Object(_)) {
            return Err("principal is not an object".into());
        }
        let id = new_id("context");
        let mut context = Tree::from_value(
            &json!({"kind":"context","ref":{"context_id":id,"run_id":run_id,"trace_id":new_id("trace"),"turn_id":new_id("turn"),"workload_id":workload_id},"principal":null,"principal_status":if field(&principal,"sub").truthy(){"VALID"}else{"UNAVAILABLE"},"context_status":"ACTIVE","created_at_utc":now(),"created_monotonic_ns":monotonic_ns(),"clock_boot_id":clock_boot_id()}),
        )?;
        context.insert("principal", principal.clone())?;
        if let Some(binding) = relation_binding {
            context.insert("tool_relation_binding", binding)?;
        }
        let context = self.append_tree(context)?;
        self.create_permission_generation_tree(&id, principal)?;
        Ok(context)
    }
    pub fn create_context(
        &mut self,
        run_id: &str,
        workload_id: &str,
        principal: Value,
    ) -> Result<Value> {
        self.create_context_tree(run_id, workload_id, Tree::from_value(&principal)?)?
            .to_value()
    }
    pub fn principal_data_origin(&mut self, principal:&Value, workload:&str) -> Result<crate::security::DataOrigin> {
        let key=crate::security::source_scope(principal,workload).ok_or("protected_source_identity_unverified")?;
        self.sync()?;
        if self.offset!=self.stamp.map(|s|s.size).unwrap_or(0) {return Err("protected_source_record_incomplete".into());}
        if self.source_overflow {return Err("protected_source_scope_capacity".into());}
        let ids=self.source_origins.get(&key).map(|entry|entry.1.clone()).unwrap_or_default();
        if !self.verify(&ids)? {return Err("protected_source_record_changed".into());}
        Ok(self.source_origins.get(&key).map(|entry|entry.0.clone()).unwrap_or_default())
    }
    pub fn data_origin(&mut self, context_id: &str) -> Result<Option<Value>> {
        self.sync()?;
        let ids=self.data_origins.get(context_id).copied().into_iter().collect::<Vec<_>>();
        if !self.verify(&ids)? {return Err("data_origin_changed".into());}
        self.data_origins.get(context_id).map(|i|self.rows[*i].value.to_value()).transpose()
    }
    pub fn resolve_tree(&mut self, context_id: &str, workload_id: &str) -> Result<Option<Tree>> {
        self.sync()?;
        let key = (context_id.into(), workload_id.into());
        let mut ids = self
            .contexts
            .get(&key)
            .copied()
            .into_iter()
            .collect::<Vec<_>>();
        if let Some(first) = self.first_contexts.get(context_id) {if !ids.contains(first){ids.push(*first);}}
        self.verify(&ids)?;
        if let (Some(first),Some(current))=(self.first_contexts.get(context_id),self.contexts.get(&key)) {
            let a=self.rows[*first].value.get("tool_relation_binding");
            let b=self.rows[*current].value.get("tool_relation_binding");
            if (a.is_some() || b.is_some()) && !matches!((a,b),(Some(x),Some(y)) if python_equal_tree(x,y)) {
                return Err("immutable_relation_binding_changed".into());
            }
        }
        Ok(self
            .contexts
            .get(&key)
            .map(|i| &self.rows[*i].value)
            .filter(|v| is(v, "context_status", "ACTIVE"))
            .cloned())
    }
    pub fn resolve(&mut self, context_id: &str, workload_id: &str) -> Result<Option<Value>> {
        self.resolve_tree(context_id, workload_id)?
            .map(|v| v.to_value())
            .transpose()
    }
    pub fn resolve_root_invocation_tree(
        &mut self,
        context_id: &str,
        workload_id: &str,
    ) -> Result<Tree> {
        self.sync()?;
        let key = (context_id.into(), workload_id.into());
        let ids = self.roots.get(&key).cloned().unwrap_or_default();
        self.verify(&ids)?;
        let roots = self
            .roots
            .get(&key)
            .filter(|v| v.len() == 1)
            .ok_or("trusted root is unavailable")?;
        Ok(self.rows[roots[0]].value.clone())
    }
    pub fn resolve_root_invocation(
        &mut self,
        context_id: &str,
        workload_id: &str,
    ) -> Result<Value> {
        self.resolve_root_invocation_tree(context_id, workload_id)?
            .to_value()
    }
    pub fn permission_generation_tree(&mut self, context_id: &str) -> Result<Tree> {
        self.sync()?;
        let ids = self
            .generations
            .get(context_id)
            .copied()
            .into_iter()
            .collect::<Vec<_>>();
        self.verify(&ids)?;
        Ok(self
            .generations
            .get(context_id)
            .map(|i| self.rows[*i].value.clone())
            .unwrap_or_else(Tree::object))
    }
    pub fn permission_generation(&mut self, context_id: &str) -> Result<Value> {
        self.permission_generation_tree(context_id)?.to_value()
    }
    pub fn create_permission_generation_tree(
        &mut self,
        context_id: &str,
        principal: Tree,
    ) -> Result<Tree> {
        if !matches!(principal, Tree::Object(_)) {
            return Err("principal is not an object".into());
        }
        self.sync()?;
        let ids = self
            .first_contexts
            .get(context_id)
            .copied()
            .into_iter()
            .collect::<Vec<_>>();
        self.verify(&ids)?;
        let context = &self.rows[*self
            .first_contexts
            .get(context_id)
            .ok_or("context is unknown")?]
        .value;
        let mut row = Tree::from_value(
            &json!({"kind":"permission_generation","permission_snapshot_id":new_id("permission"),"context_id":context_id,"run_id":null,"turn_id":null,"principal":null,"permission_status":if field(&principal,"sub").truthy(){"VALID"}else{"UNAVAILABLE"},"created_at_utc":now()}),
        )?;
        row.insert("run_id", required(field(context, "ref"), "run_id")?)?;
        row.insert("turn_id", required(field(context, "ref"), "turn_id")?)?;
        row.insert("principal", principal)?;
        self.append_tree(row)
    }
    pub fn create_permission_generation(
        &mut self,
        context_id: &str,
        principal: Value,
    ) -> Result<Value> {
        self.create_permission_generation_tree(context_id, Tree::from_value(&principal)?)?
            .to_value()
    }
    pub fn create_invocation_tree(
        &mut self,
        context_id: &str,
        workload_id: &str,
        capability_id: &str,
        parent_invocation_id: Option<&str>,
        caused_by_event_id: Option<&str>,
    ) -> Result<Tree> {
        let context = self
            .resolve_tree(context_id, workload_id)?
            .ok_or("context is unavailable")?;
        self.sync()?;
        let ids = parent_invocation_id
            .and_then(|id| self.invocations.get(id))
            .copied()
            .into_iter()
            .collect::<Vec<_>>();
        self.verify(&ids)?;
        let parent = parent_invocation_id
            .and_then(|id| self.invocations.get(id))
            .map(|i| self.rows[*i].value.clone());
        let context_ref = field(&context, "ref");
        let run_id = required(context_ref, "run_id")?;
        if parent_invocation_id.is_some()
            && !parent.as_ref().is_some_and(|p| {
                python_equal_tree(field(p, "run_id"), &run_id)
                    && is(p, "workload_id", workload_id)
                    && is(p, "context_id", context_id)
            })
        {
            return Err("parent is invalid".into());
        }
        let generation = self.permission_generation_tree(context_id)?;
        let id = new_id("invocation");
        let mut row = Tree::from_value(
            &json!({"kind":"invocation","context_id":context_id,"run_id":null,"trace_id":null,"turn_id":null,"workload_id":workload_id,"invocation_id":id,"parent_invocation_id":parent_invocation_id,"chain_ref":null,"caused_by_event_id":caused_by_event_id,"capability_id":capability_id,"permission_snapshot_id":null,"permission_status":null,"state":"CREATED","created_at_utc":now(),"created_monotonic_ns":monotonic_ns(),"clock_boot_id":clock_boot_id()}),
        )?;
        row.insert("run_id", run_id)?;
        row.insert("trace_id", required(context_ref, "trace_id")?)?;
        row.insert("turn_id", required(context_ref, "turn_id")?)?;
        row.insert(
            "chain_ref",
            match parent {
                Some(p) => required(&p, "chain_ref")?,
                None => Tree::String(id.into()),
            },
        )?;
        row.insert(
            "permission_snapshot_id",
            field(&generation, "permission_snapshot_id").clone(),
        )?;
        row.insert(
            "permission_status",
            if generation.truthy() {
                field(&generation, "permission_status").clone()
            } else {
                Tree::String("UNAVAILABLE".into())
            },
        )?;
        self.append_tree(row)
    }
    pub fn create_invocation(
        &mut self,
        context_id: &str,
        workload_id: &str,
        capability_id: &str,
        parent_invocation_id: Option<&str>,
        caused_by_event_id: Option<&str>,
    ) -> Result<Value> {
        self.create_invocation_tree(
            context_id,
            workload_id,
            capability_id,
            parent_invocation_id,
            caused_by_event_id,
        )?
        .to_value()
    }
    pub fn create_attempt_tree(&mut self, invocation_id: &str) -> Result<Tree> {
        self.sync()?;
        let ids = self
            .invocations
            .get(invocation_id)
            .copied()
            .into_iter()
            .collect::<Vec<_>>();
        self.verify(&ids)?;
        let invocation = &self.rows[*self
            .invocations
            .get(invocation_id)
            .ok_or("invocation is unknown")?]
        .value;
        let mut row = Tree::from_value(
            &json!({"kind":"attempt","attempt_id":new_id("attempt"),"invocation_id":invocation_id,"run_id":null,"state":"STARTED","created_at_utc":now(),"created_monotonic_ns":monotonic_ns(),"clock_boot_id":clock_boot_id()}),
        )?;
        row.insert("run_id", required(invocation, "run_id")?)?;
        self.append_tree(row)
    }
    pub fn create_attempt(&mut self, invocation_id: &str) -> Result<Value> {
        self.create_attempt_tree(invocation_id)?.to_value()
    }
    fn projection_candidates(&self, request: &Value) -> Vec<usize> {
        let mut ids: Vec<usize> = Vec::new();
        for (map, key) in [
            (&self.projection_contexts, "context_id"),
            (&self.projection_invocations, "invocation_id"),
            (&self.projection_attempts, "attempt_id"),
        ] {
            if let Some(rows) = request
                .get(key)
                .and_then(Value::as_str)
                .and_then(|k| map.get(k))
            {
                ids.extend(rows)
            }
        }
        let mut known = ids.iter().copied().collect::<HashSet<_>>();
        for i in ids.clone() {
            if let Some(rows) =
                s(&self.rows[i].value, "event_id").and_then(|id| self.projection_events.get(&id))
            {
                for &id in rows {
                    if known.insert(id) {
                        ids.push(id)
                    }
                }
            }
        }
        ids
    }
    /// Request contains only validated scalar identity fields; returned rows retain all fields.
    pub fn projection_records_tree(&mut self, request: &Value) -> Result<Vec<Tree>> {
        self.sync()?;
        let mut checked = self.projection_candidates(request);
        if let Some(i) = request
            .get("context_id")
            .and_then(Value::as_str)
            .and_then(|id| self.generations.get(id))
        {
            checked.push(*i)
        }
        self.verify(&checked)?;
        Ok(self
            .projection_candidates(request)
            .iter()
            .map(|i| self.rows[*i].value.clone())
            .collect())
    }
    pub fn projection_records(&mut self, request: &Value) -> Result<Vec<Value>> {
        values(self.projection_records_tree(request)?)
    }
}
