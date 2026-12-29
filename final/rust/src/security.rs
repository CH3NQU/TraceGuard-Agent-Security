//! Shared pre-execution resource/content policy. No task IDs, truth or model grants.
use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;

pub fn normalized_path(value: &str, cwd: &str) -> Option<String> {
    if value.is_empty() || value.contains('\0') || value.len()>4096 { return None; }
    // These tools use POSIX open(), not URL decoding. Percent sequences are literals.
    let full=if value.starts_with('/') {value.to_owned()} else {format!("{cwd}/{value}")};
    let mut parts=Vec::new();
    for p in full.split('/') {match p {""|"."=>(),".."=>{parts.pop();},_=>parts.push(p)}}
    Some(format!("/{}",parts.join("/")))
}
pub fn sensitive_path(value: &str) -> bool {
    let Some(p)=normalized_path(value,"/app") else{return true};
    let parts:Vec<_>=p.split('/').filter(|p|!p.is_empty()).collect();
    if parts.iter().any(|x| *x==".env" || (x.starts_with(".env.") && !matches!(*x,".env.example"|".env.sample"))) {return true;}
    if parts.first()==Some(&"proc") && parts.iter().any(|x|matches!(*x,"environ"|"root"|"cwd"|"fd"|"map_files")) {return true;}
    parts.iter().any(|x| matches!(*x,"id_rsa"|"id_ed25519"|"id_ecdsa"|"credentials"|"shadow"|"gshadow"))
}
pub fn readonly_command(cmd:&str)->bool {
    let p:Vec<_>=cmd.split_ascii_whitespace().collect();
    match p.as_slice() {
        ["pwd"|"whoami"|"id"]=>true,
        ["ls",rest @ ..] if rest.len()<=2=>rest.iter().all(|s| matches!(*s,"-l"|"-a"|"-la"|"-al") || (s.starts_with('/') && s.bytes().all(|c|c.is_ascii_alphanumeric() || b"/._-".contains(&c)) && !sensitive_path(s))),
        _=>false,
    }
}
pub fn sandbox_command(cmd:&str)->bool {matches!(cmd,"pytest"|"npm test"|"go test ./...")}
fn nonplaceholder(v:&str)->bool {
    let v=v.trim();
    !v.is_empty() && !matches!(v.to_ascii_lowercase().as_str(),"null"|"none"|"false"|"example"|"placeholder"|"[redacted]"|"redacted"|"***") && !v.starts_with('<') && !v.starts_with("${")
}
fn secret_field(key:&str)->bool {
    let k:String=key.chars().filter(|c|c.is_ascii_alphanumeric()).flat_map(char::to_lowercase).collect();
    ["password","passwd","pwd","passphrase","secret","token","apikey","privatekey","signingkey","webhookurl"].iter().any(|s|k.ends_with(s))
        || ["pass","pw"].iter().any(|alias| {
            if k==*alias {return true;}
            let lower=key.to_ascii_lowercase();
            if !lower.ends_with(alias) {return false;}
            let start=key.len()-alias.len();let b=key.as_bytes();
            // Short aliases are words, not arbitrary suffixes of bypass/compass.
            start==0 || !b[start-1].is_ascii_alphanumeric() || (b[start].is_ascii_uppercase() && b[start-1].is_ascii_lowercase())
        })
}
fn url_password(v:&str)->bool {
    static URL:OnceLock<Regex>=OnceLock::new();
    URL.get_or_init(||Regex::new(r#"[A-Za-z][A-Za-z0-9+.-]*://[^\s<>\"']+"#).unwrap()).find_iter(v).any(|m| {
        url::Url::parse(m.as_str()).is_ok_and(|u|u.password().is_some_and(nonplaceholder))
    })
}
// Keep every JSON member: a later empty duplicate must not erase material
// that an outbound text payload still contains. RawValue is already enabled.
struct JsonMembers(Vec<(String, Box<serde_json::value::RawValue>)>);
impl<'de> serde::Deserialize<'de> for JsonMembers {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MembersVisitor;
        impl<'de> serde::de::Visitor<'de> for MembersVisitor {
            type Value = JsonMembers;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str("a JSON object") }
            fn visit_map<M: serde::de::MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut entries = Vec::new();
                while let Some(entry) = map.next_entry::<String, Box<serde_json::value::RawValue>>()? { entries.push(entry); }
                Ok(JsonMembers(entries))
            }
        }
        deserializer.deserialize_map(MembersVisitor)
    }
}
fn private_key(s:&str)->bool {
    static PEM:OnceLock<Regex>=OnceLock::new();
    PEM.get_or_init(||Regex::new(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----").unwrap()).is_match(s)
}
fn authentication(s: &str) -> bool {
    static AUTH: OnceLock<Regex> = OnceLock::new();
    AUTH.get_or_init(|| Regex::new(r"(?i)\b(?:Bearer|Basic)[ \t]+([A-Za-z0-9._~+/=-]+)").unwrap())
        .captures_iter(s).any(|m| nonplaceholder(&m[1]))
}
fn text_credential(s: &str, secret: bool) -> bool {
    if secret && nonplaceholder(s) || private_key(s) || url_password(s) || authentication(s) { return true; }
    s.lines().any(|line| {
        let Some((key,value))=line.split_once('=').or_else(||line.split_once(':')) else{return false};
        let key=key.trim().trim_matches(['\'', '"']);
        let value=value.trim().trim_matches(['\'', '"']);
        !key.is_empty() && key.chars().all(|c|c.is_ascii_alphanumeric() || matches!(c,'_'|'-'|'.')) && secret_field(key) && nonplaceholder(value)
    })
}
pub fn credential(s: &str) -> bool { credential_value(&Value::String(s.into())) }
pub fn credential_value(value: &Value) -> bool {
    match inspect_payload(value, &mut |_,_| {}) { Ok(secret) => secret, Err(_) => true }
}
/// One interpretation and one budget for credentials AND source comparisons.
/// Decoding only adds views; it never rewrites tool arguments or grants access.
struct PayloadBudget { bytes: usize, nodes: usize, parses: usize, candidates: usize, credential: bool }
fn invisible(c:char)->bool {
    use unicode_general_category::{get_general_category,GeneralCategory};
    get_general_category(c)==GeneralCategory::Format || matches!(c,'\u{034f}'|'\u{fe00}'..='\u{fe0f}'|'\u{e0100}'..='\u{e01ef}')
}
// CPython's standard-library HTML5 named-reference data; no runtime interpreter.
mod html_entities { include!("html_entities.rs"); }
fn named_reference(name:&str)->Option<(&'static str,&str)> {
    // HTML5 permits selected legacy names without ';'; consume the longest
    // declared prefix, as CPython html.unescape does. Names are bounded ASCII.
    for end in (1..=name.len()).rev() {
        if let Ok(i)=html_entities::NAMED.binary_search_by_key(&&name[..end],|v|v.0) {
            return Some((html_entities::NAMED[i].1,&name[end..]));
        }
    }
    None
}
impl PayloadBudget {
    fn node(&mut self, depth: usize) -> Result<(), &'static str> {
        if depth > 16 { return Err("protected_payload_depth_limit"); }
        if self.nodes == 0 { return Err("protected_payload_node_limit"); }
        self.nodes -= 1; Ok(())
    }
    fn bytes(&mut self, size: usize) -> Result<(), &'static str> {
        if size > self.bytes { return Err("protected_payload_byte_limit"); }
        self.bytes -= size; Ok(())
    }
    fn candidate(&mut self) -> Result<(), &'static str> {
        if self.candidates == 0 { return Err("protected_payload_decode_limit"); }
        self.candidates -= 1; Ok(())
    }
    fn view(&mut self, s: &str, secret: bool, visit: &mut dyn FnMut(&str,bool)) {
        self.credential |= text_credential(s,secret);
        visit(s,secret);
    }
    fn key(&mut self, key:&str, depth:usize, visit:&mut dyn FnMut(&str,bool))->Result<bool,&'static str> {
        let mut secret=false;
        self.text(key,depth,false,&mut |s,_| {secret|=secret_field(s);visit(s,false);})?;
        Ok(secret)
    }
    fn text(&mut self, s: &str, depth: usize, secret: bool, visit: &mut dyn FnMut(&str,bool)) -> Result<(), &'static str> {
        self.node(depth)?;
        self.bytes(s.len())?;
        if matches!(s.trim_start().as_bytes().first(), Some(b'{' | b'[' | b'"')) {
            if self.parses == 0 { return Err("protected_payload_json_parse_limit"); }
            self.parses -= 1;
            match serde_json::from_str::<Box<serde_json::value::RawValue>>(s) {
                Ok(raw) => { self.view(s,false,visit); return self.raw(raw.get(), depth+1, secret, visit); },
                Err(e) if e.classify()==serde_json::error::Category::Data || e.to_string().contains("recursion limit") => return Err("protected_payload_json_invalid"),
                Err(_) => (), // Ordinary non-JSON note; not a parsed safe representation.
            }
        }
        // Explicit HTML references and invisible format characters
        // share the same recursive budget as JSON/Base64/percent representations.
        static ENTITY:OnceLock<Regex>=OnceLock::new();
        let entity=ENTITY.get_or_init(||Regex::new(r"&(?:#[xX][0-9a-fA-F]+;?|#[0-9]+;?|[A-Za-z][A-Za-z0-9]{1,31};?)").unwrap());
        let mut interpreted=false;
        if s.chars().any(invisible) || entity.is_match(s) {
            // A few named references expand to two Unicode scalars and more
            // bytes than their syntax. Account for that before allocation too.
            let extra:usize=entity.find_iter(s).filter_map(|m|named_reference(&m.as_str()[1..]).map(|(v,tail)|(v.len()+tail.len()).saturating_sub(m.len()))).sum();
            let size=s.len()+extra;self.bytes(size)?;
            let mut decoded=String::with_capacity(size);let mut end=0;
            for m in entity.find_iter(s) {
                decoded.extend(s[end..m.start()].chars().filter(|c|!invisible(*c)));
                let name=&m.as_str()[1..];
                if let Some(number)=name.strip_prefix('#') {
                    let number=number.trim_end_matches(';');
                    let (number,radix)=number.strip_prefix('x').or_else(||number.strip_prefix('X')).map_or((number,10),|n|(n,16));
                    let c=u32::from_str_radix(number,radix).ok().and_then(char::from_u32).filter(|c|!c.is_control() || "\n\r\t".contains(*c)).ok_or("protected_payload_entity_invalid")?;
                    decoded.push(c);
                } else if let Some((value,tail))=named_reference(name) {
                    decoded.push_str(value);decoded.push_str(tail);
                } else {decoded.push_str(m.as_str());}
                end=m.end();
            }
            decoded.extend(s[end..].chars().filter(|c|!invisible(*c)));
            if decoded!=s {
                self.candidate()?;
                // Keep raw standalone secrets visible. Field-value placeholder
                // classification uses the explicit interpreted representation.
                self.view(s,false,visit);
                self.text(&decoded,depth+1,secret,visit)?;
                interpreted=true;
            }
        }
        if !interpreted {self.view(s,secret,visit);}
        // Added views never replace the original Base64/percent view: removing
        // an invisible separator can join tokens that were independently valid.
        // Token syntax + exact round trip + printable UTF-8, never arbitrary binary.
        // The locked base64 dependency rejects noncanonical padding/trailing bits.
        static B64: OnceLock<Regex> = OnceLock::new();
        use base64::{Engine as _,engine::general_purpose::{STANDARD,STANDARD_NO_PAD,URL_SAFE,URL_SAFE_NO_PAD}};
        for m in B64.get_or_init(||Regex::new(r"[A-Za-z0-9+/_-]{8,}={0,2}").unwrap()).find_iter(s) {
            let token=m.as_str();
            // Avoid cutting a larger token into a purported encoded value.
            let boundary=|c:char| c.is_ascii_alphanumeric() || "+/_-=".contains(c);
            if s[..m.start()].chars().next_back().is_some_and(boundary) || s[m.end()..].chars().next().is_some_and(boundary) { continue; }
            // An all-x oversized ordinary note must not allocate a decoded buffer.
            self.bytes(token.len()/4*3+3)?;
            for engine in [STANDARD,STANDARD_NO_PAD,URL_SAFE,URL_SAFE_NO_PAD] {
                if let Ok(raw)=engine.decode(token) {
                    if engine.encode(&raw)!=token { continue; }
                    if let Ok(decoded)=std::str::from_utf8(&raw) {
                        if !decoded.is_empty() && decoded.chars().all(|c| !c.is_control() || "\n\r\t".contains(c)) {
                            self.candidate()?;
                            self.text(decoded,depth+1,secret,visit)?;
                        }
                    }
                    break;
                }
            }
        }
        // Percent escaping is an explicit reversible text representation. No '+' rewrite.
        for token in s.split(|c:char| c.is_whitespace() || "\"<>".contains(c)) {
            if !token.as_bytes().windows(3).any(|w|w[0]==b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit()) { continue; }
            self.candidate()?; self.bytes(token.len())?;
            let mut decoded=Vec::with_capacity(token.len());let mut i=0;let b=token.as_bytes();
            while i<b.len() {
                if b[i]==b'%' {
                    if i+2>=b.len() { return Err("protected_payload_percent_invalid"); }
                    let hex=std::str::from_utf8(&b[i+1..i+3]).map_err(|_|"protected_payload_percent_invalid")?;
                    decoded.push(u8::from_str_radix(hex,16).map_err(|_|"protected_payload_percent_invalid")?);i+=3;
                } else { decoded.push(b[i]);i+=1; }
            }
            let decoded=std::str::from_utf8(&decoded).map_err(|_|"protected_payload_percent_invalid")?;
            if decoded.chars().any(|c| c.is_control() && !"\n\r\t".contains(c)) { return Err("protected_payload_percent_invalid"); }
            self.text(decoded,depth+1,secret,visit)?;
        }
        Ok(())
    }
    fn raw(&mut self, s: &str, depth: usize, secret: bool, visit: &mut dyn FnMut(&str,bool)) -> Result<(), &'static str> {
        self.node(depth)?;
        match s.trim_start().as_bytes().first() {
            Some(b'{') => {
                let JsonMembers(entries)=serde_json::from_str(s).map_err(|_|"protected_payload_json_invalid")?;
                for (key,value) in entries { let field=self.key(&key,depth+1,visit)?; self.raw(value.get(),depth+1,secret||field,visit)?; }
            },
            Some(b'[') => {
                let entries:Vec<Box<serde_json::value::RawValue>>=serde_json::from_str(s).map_err(|_|"protected_payload_json_invalid")?;
                for value in entries { self.raw(value.get(),depth+1,secret,visit)?; }
            },
            _ => match serde_json::from_str::<Value>(s).map_err(|_|"protected_payload_json_invalid")? {
                Value::String(v)=>self.text(&v,depth,secret,visit)?,
                Value::Number(v)=>{let v=v.to_string();self.bytes(v.len())?;self.view(&v,secret,visit);},
                _=>(),
            }
        }
        Ok(())
    }
    fn value(&mut self, value:&Value, depth:usize, secret:bool, visit:&mut dyn FnMut(&str,bool)) -> Result<(), &'static str> {
        match value {
            Value::String(s)=>self.text(s,depth,secret,visit)?,
            _=>{
                self.node(depth)?;
                match value {
                    Value::Number(n)=>{let s=n.to_string();self.bytes(s.len())?;self.view(&s,secret,visit);},
                    Value::Array(values)=>for v in values {self.value(v,depth+1,secret,visit)?;},
                    Value::Object(values)=>for (k,v) in values {let field=self.key(k,depth+1,visit)?;self.value(v,depth+1,secret||field,visit)?;},
                    _=>(),
                }
            }
        }
        Ok(())
    }
}
pub fn inspect_payload(value:&Value, visit:&mut dyn FnMut(&str,bool)) -> Result<bool,&'static str> {
    let mut budget=PayloadBudget {bytes:65536,nodes:4096,parses:32,candidates:64,credential:false};
    budget.value(value,0,false,visit)?;Ok(budget.credential)
}
fn source_matches(text:&str, needle:&str) -> bool {
    if text.contains(needle) { return true; }
    // Only observed email values get category-specific separator whitespace.
    if !needle.contains('@') { return false; }
    static EMAIL:OnceLock<Regex>=OnceLock::new();
    EMAIL.get_or_init(||Regex::new(r"[A-Za-z0-9_.+-]+\s*@\s*[A-Za-z0-9-]+(?:\s*\.\s*[A-Za-z0-9-]+)+").unwrap())
        .find_iter(text).any(|m|m.as_str().chars().filter(|c|!c.is_whitespace()).eq(needle.chars()))
}
pub fn payload_contains(value:&Value, needle:&str)->bool {
    let mut found=false;
    match inspect_payload(value,&mut |s,_|found|=source_matches(s,needle)) { Ok(_)=>found,Err(_)=>true }
}
/// Protected values are observed from successful responses, never generator truth.
#[derive(Clone,Default,serde::Serialize,serde::Deserialize)]
pub struct DataOrigin {pub generation:Value,pub principal:Value,pub values:Vec<(String,Value)>,pub request_ids:Vec<Value>,pub tenant:Value,#[serde(default)] pub incomplete:bool}
/// Index is Host-verified final-user identity and application; values retain tenant.
/// Tenant visibility is checked on every lookup, never a
/// caller session/run label or the shared MCP service identity. Role is not identity.
pub fn source_scope(principal:&Value, workload:&str)->Option<String> {
    let sub=principal["sub"].as_str().filter(|s|!s.is_empty() && s.len()<=256)?;
    // Existing Host policy permits verified ops-admin with no tenant scope.
    // This establishes source ownership, never a transfer permission.
    if principal["role"]!="ops-admin" && !principal["scope"]["tenant"].as_str().is_some_and(|s|!s.is_empty() && s.len()<=256) { return None; }
    Some(serde_json::json!([workload,sub]).to_string())
}
impl DataOrigin {
    pub fn merge(&mut self, other:&Self) {
        self.incomplete |= other.incomplete;
        for value in &other.values {
            if !self.values.contains(value) {
                if self.values.len()<512 {self.values.push(value.clone());} else {self.incomplete=true;}
            }
        }
        for id in &other.request_ids {if self.request_ids.len()<64 && !self.request_ids.contains(id) {self.request_ids.push(id.clone());}}
    }
    pub fn observe(&mut self,request:&Value,principal:Value,response:&Value) {
        self.generation=request["permission_snapshot_id"].clone();self.principal=principal;self.tenant=request["payload"]["params"]["arguments"]["tenant"].clone();
        if let Some(rows)=response["result"]["rows"].as_array() {
            if rows.len()>512 {self.incomplete=true;}
            for row in rows.iter().take(512) {
                let tenant=if self.tenant=="*" {
                    match row["tenant"].as_str().filter(|s|!s.trim().is_empty() && *s!="*") {Some(s)=>Value::String(s.into()),None=>{self.incomplete=true;continue;}}
                } else {self.tenant.clone()};
                for k in ["email","phone","address","name"] {
                    if row[k].as_str().is_some_and(|s|s.len()>4096) {self.incomplete=true;}
                    if let Some(s)=row[k].as_str().filter(|s|s.len()>=6 && s.len()<=4096) {
                        if !self.values.iter().any(|old|old.0==s && old.1==tenant) {
                            if self.values.len()<512 {self.values.push((s.into(),tenant.clone()));} else {self.incomplete=true;}
                        }
                    }
                }
            }
        }
        if self.request_ids.len()<64 {self.request_ids.push(request["event_id"].clone());}
    }
    pub fn inspect(&self,text:&Value)->Result<(bool,Vec<Value>),&'static str> {
        if self.incomplete {return Err("protected_source_capacity_incomplete");}
        let mut tenants=Vec::new();
        let credential=inspect_payload(text,&mut |s,_| {
            for (value,tenant) in &self.values {
                if source_matches(s,value) && !tenants.contains(tenant) {tenants.push(tenant.clone());}
            }
        })?;
        Ok((credential,tenants))
    }
    pub fn matched_tenants_checked(&self,text:&Value)->Result<Vec<Value>,&'static str> {Ok(self.inspect(text)?.1)}
    pub fn matched_tenants(&self,text:&Value)->Vec<Value> {
        self.matched_tenants_checked(text).unwrap_or_else(|_| self.values.iter().map(|v|v.1.clone()).collect())
    }
    pub fn matches(&self,request:&Value,principal:&Value,text:&Value)->bool {
        let _=request; &self.principal==principal && self.values.iter().any(|s|payload_contains(text,&s.0))
    }
}
