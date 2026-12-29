use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs::File,
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    path::PathBuf,
};

/// App observations are evidence only, never authorization. Read byte offsets,
/// and consume an observation once after checking all host association fields.
pub struct FrameReader {
    path: PathBuf,
    offset: u64,
    pending: HashMap<String, (Value, u64, Vec<u8>)>,
    selected: Option<(u64, Vec<u8>)>,
}
impl FrameReader {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            offset: 0,
            pending: HashMap::new(),
            selected: None,
        }
    }
    fn read_pending(&mut self) -> crate::Result<()> {
        let file = File::open(&self.path)?;
        if file.metadata()?.len() < self.offset {
            self.offset = 0;
            self.pending.clear();
        }
        let mut reader = BufReader::new(file);
        reader.seek(SeekFrom::Start(self.offset))?;
        loop {
            let start = reader.stream_position()?;
            let mut line = Vec::new();
            if reader.read_until(b'\n', &mut line)? == 0 {
                break;
            }
            if !line.ends_with(b"\n") {
                self.offset = start;
                break;
            }
            let row: Value = serde_json::from_slice(&line)?;
            if let Some(key) = row["observation_id"].as_str() {
                self.pending.insert(key.to_owned(), (row, start, line));
            }
            self.offset = reader.stream_position()?;
        }
        Ok(())
    }
    pub(crate) fn preload(&mut self) {
        // Preserve consume()'s evidence-missing behavior on unavailable sources.
        let _ = self.read_pending();
    }
    pub fn consume(
        &mut self,
        id: Option<&str>,
        context: Option<&str>,
        path: &str,
        tool: &str,
    ) -> Value {
        self.selected = None;
        let missing = json!({"status":"MISSING","frames":[]});
        let Some(id) = id.filter(|s| !s.is_empty()) else {
            return missing;
        };
        let result = self.read_pending();
        if result.is_err() {
            return missing;
        }
        let Some((row, offset, raw)) = self.pending.remove(id) else {
            return missing;
        };
        if row["context_id"].as_str() != context
            || row["path"] != path
            || row["tool"] != tool
            || !row["frames"].as_array().is_some_and(|a| !a.is_empty())
        {
            return missing;
        }
        self.selected = Some((offset, raw));
        let mut out = json!({"status":"CAPTURED","observation_id":id,"frames":row["frames"]});
        if row["message_context"].is_object() {
            out["message_context"] = row["message_context"].clone();
        }
        out
    }
    /// A captured source cannot silently change during semantic/network waits.
    /// Missing observations remain evidence-missing; this is not a new identity.
    pub fn selected_snapshot(&self) -> Self {
        Self {path:self.path.clone(),offset:0,pending:HashMap::new(),selected:self.selected.clone()}
    }
    pub fn revalidate_selected(&self) -> crate::Result<()> {
        if let Some((offset, original)) = &self.selected {
            let mut file = File::open(&self.path)?;
            file.seek(SeekFrom::Start(*offset))?;
            let mut actual = vec![0; original.len()];
            file.read_exact(&mut actual)?;
            if actual != *original {
                return Err("source_changed_before_send".into());
            }
        }
        Ok(())
    }
}
