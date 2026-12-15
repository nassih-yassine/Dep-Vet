//! Subcommand wiring kept out of `main.rs`.

pub mod audit;
pub mod cache;
pub mod fix;
pub mod hooks;
pub mod init;
pub mod mcp;
pub mod outdated;
pub mod output;

use dep_vet::model::TOOL_ERROR_EXIT_CODE as TOOL_ERROR;
