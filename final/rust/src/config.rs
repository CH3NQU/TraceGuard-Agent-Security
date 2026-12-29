use crate::Result;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::PathBuf};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    pub destination: String,
    pub capability: String,
    pub upstream: String,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: String,
    pub upstream: String,
    pub contexts: PathBuf,
    pub events: PathBuf,
    pub frames: Option<PathBuf>,
    pub workload_id: String,
    pub run_id: String,
    pub mode: String,
    pub semantic_mode: String,
    #[serde(default)]
    pub routes: BTreeMap<String, RouteConfig>,
    pub semantic_worker: Option<Vec<String>>,
}
impl Config {
    pub fn load(path: &str) -> Result<Self> {
        let config: Self = serde_json::from_slice(&std::fs::read(path)?)?;
        config.validate()?;
        Ok(config)
    }
    pub fn validate(&self) -> Result<()> {
        if !matches!(self.mode.as_str(), "monitor" | "block")
            || !matches!(self.semantic_mode.as_str(), "Shadow" | "Candidate")
        {
            return Err("invalid mode".into());
        }
        if self.semantic_mode == "Candidate"
            && (self.mode != "block" || self.semantic_worker.as_ref().is_none_or(|v| v.is_empty()))
        {
            return Err("Candidate requires block mode and a semantic worker".into());
        }
        if self.workload_id.is_empty()
            || self.run_id.is_empty()
            || self.contexts.as_os_str().is_empty()
        {
            return Err("missing host-owned binding configuration".into());
        }
        Ok(())
    }
}
