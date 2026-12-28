//! Root compatibility shim; canonical implementation lives in `synvoid-http`
//! (`streaming_waf_body`), not in the generic `synvoid-http-client` transport.
pub use synvoid_http::streaming_waf_body::{
    StreamingWafBody, StreamingWafDecision, StreamingWafScanner,
};
