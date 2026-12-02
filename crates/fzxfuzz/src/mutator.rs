//! Prefix-pinned, structure-aware co-fuzzing mutator for LibAFL (`CoFuzzMutator`).
//!
//! Responsibilities:
//! 1. **Config-channel framing integrity (C1):** In `NOVEL` mode, every test case
//!    has the fixed wire layout `[16-byte config control prefix | payload]`.
//!    Standard havoc mutations applied across the raw buffer can shift or delete
//!    bytes across the boundary. `CoFuzzMutator` splits the input at byte 16,
//!    mutates the config prefix and the protocol payload independently (or
//!    jointly), and reassembles an exact 16-byte prefix every iteration.
//! 2. **HTTP / firmware structure awareness (Stage 2):** Pins valid request
//!    framing (`GET /goform/...`, `POST /goform/...`) and splices endpoints,
//!    form field names, boundary lengths, and delimiter characters mined
//!    offline from the firmware image so inputs survive the first parser.

use std::borrow::Cow;

use libafl::{
    inputs::{BytesInput, HasMutatorBytes},
    mutators::{MutationResult, Mutator},
    state::HasRand,
    Error,
};
use libafl_bolts::{rands::Rand, Named};

/// Fixed config-control prefix size (must match `CFG_PREFIX_LEN` in `oracle/liboracle.c`).
pub const CFG_PREFIX_LEN: usize = 16;

/// Defensive boundary and protocol-delimiter probe values used to exercise
/// bounds checks, path normalization, and command-sink validation.
const PROBE_VALUES: &[&[u8]] = &[
    b"1",
    b"0",
    b"X",
    b"Z",
    b"localhost",
    b"192.168.0.1",
    b"a;b",
    b"a|b",
    b"a&b",
    b"../../../etc/passwd",
    b"%s%s%s%s",
];

pub struct CoFuzzMutator<M> {
    inner: M,
    novel: bool,
    endpoints: Vec<Vec<u8>>,
    fields: Vec<Vec<u8>>,
    name: Cow<'static, str>,
}

impl<M> CoFuzzMutator<M> {
    pub fn new(
        inner: M,
        novel: bool,
        mut endpoints: Vec<Vec<u8>>,
        mut fields: Vec<Vec<u8>>,
    ) -> Self {
        if endpoints.is_empty() {
            endpoints.push(b"/goform/getProduct".to_vec());
            endpoints.push(b"/goform/sys".to_vec());
        }
        if fields.is_empty() {
            for f in [
                b"name".as_slice(),
                b"host".as_slice(),
                b"mode".as_slice(),
                b"diag".as_slice(),
                b"crash".as_slice(),
            ] {
                fields.push(f.to_vec());
            }
        }
        Self {
            inner,
            novel,
            endpoints,
            fields,
            name: Cow::Borrowed("CoFuzzMutator"),
        }
    }

    fn mutate_prefix<S: HasRand>(&self, state: &mut S, prefix: &mut [u8; CFG_PREFIX_LEN]) {
        let count = 1 + state.rand_mut().below(3);
        for _ in 0..count {
            let idx = state.rand_mut().below(CFG_PREFIX_LEN);
            match state.rand_mut().below(3) {
                0 => prefix[idx] = (state.rand_mut().next() & 0xff) as u8,
                1 => prefix[idx] = prefix[idx].wrapping_add(1),
                _ => {
                    let bit = (state.rand_mut().next() & 7) as u8;
                    prefix[idx] ^= 1u8 << bit;
                }
            }
        }
    }

    fn mutate_http_structure<S: HasRand>(&self, state: &mut S, payload: &mut BytesInput) {
        let choice = state.rand_mut().below(4);
        match choice {
            0 => {
                // Swap / pin endpoint with firmware-mined /goform/ path while keeping query/body
                let ep_idx = state.rand_mut().below(self.endpoints.len());
                let ep = &self.endpoints[ep_idx];
                let method: &[u8] = if state.rand_mut().below(2) == 0 {
                    b"GET "
                } else {
                    b"POST "
                };
                let old = payload.bytes().to_vec();
                let mut rebuilt = Vec::with_capacity(old.len() + ep.len() + 48);
                rebuilt.extend_from_slice(method);
                rebuilt.extend_from_slice(ep);
                if let Some(qpos) = old.iter().position(|&b| b == b'?') {
                    rebuilt.extend_from_slice(&old[qpos..]);
                } else {
                    rebuilt.extend_from_slice(b"?");
                    let f_idx = state.rand_mut().below(self.fields.len());
                    rebuilt.extend_from_slice(&self.fields[f_idx]);
                    rebuilt.extend_from_slice(b"=1 HTTP/1.1\r\nHost: 192.168.0.1\r\n\r\n");
                }
                replace_bytes(payload, &rebuilt);
            }
            1 => {
                // Inject a firmware field=probe pair into query string or POST body
                let f_idx = state.rand_mut().below(self.fields.len());
                let field = &self.fields[f_idx];
                let mut val: Vec<u8> = if state.rand_mut().below(5) == 0 {
                    // Long boundary string to exercise fixed-size stack/heap buffers
                    let len = if state.rand_mut().below(2) == 0 { 96 } else { 256 };
                    vec![b'A'; len]
                } else {
                    let p_idx = state.rand_mut().below(PROBE_VALUES.len());
                    PROBE_VALUES[p_idx].to_vec()
                };

                let old = payload.bytes().to_vec();
                let mut rebuilt = Vec::with_capacity(old.len() + field.len() + val.len() + 16);
                if let Some(pos) = find_subslice(&old, b" HTTP/") {
                    rebuilt.extend_from_slice(&old[..pos]);
                    let sep = if old[..pos].contains(&b'?') { b'&' } else { b'?' };
                    rebuilt.push(sep);
                    rebuilt.extend_from_slice(field);
                    rebuilt.push(b'=');
                    rebuilt.append(&mut val);
                    rebuilt.extend_from_slice(&old[pos..]);
                } else if let Some(pos) = find_subslice(&old, b"\r\n\r\n") {
                    rebuilt.extend_from_slice(&old[..pos]);
                    let sep = if old[..pos].contains(&b'?') { b'&' } else { b'?' };
                    rebuilt.push(sep);
                    rebuilt.extend_from_slice(field);
                    rebuilt.push(b'=');
                    rebuilt.append(&mut val);
                    rebuilt.extend_from_slice(&old[pos..]);
                } else {
                    let ep_idx = state.rand_mut().below(self.endpoints.len());
                    rebuilt.extend_from_slice(b"GET ");
                    rebuilt.extend_from_slice(&self.endpoints[ep_idx]);
                    rebuilt.push(b'?');
                    rebuilt.extend_from_slice(field);
                    rebuilt.push(b'=');
                    rebuilt.append(&mut val);
                    rebuilt.extend_from_slice(b" HTTP/1.1\r\nHost: 192.168.0.1\r\n\r\n");
                }
                replace_bytes(payload, &rebuilt);
            }
            2 => {
                // Stretch an existing `key=value` field in-place to probe parser limits
                let old = payload.bytes().to_vec();
                if let Some(eq) = old.iter().position(|&b| b == b'=') {
                    let after = eq + 1;
                    let end = old[after..]
                        .iter()
                        .position(|&b| matches!(b, b'&' | b' ' | b'\r' | b'\n'))
                        .map(|p| after + p)
                        .unwrap_or(old.len());
                    let stretch = if state.rand_mut().below(2) == 0 { 80 } else { 192 };
                    let mut rebuilt = Vec::with_capacity(old.len() + stretch);
                    rebuilt.extend_from_slice(&old[..after]);
                    let ch = if state.rand_mut().below(2) == 0 { b'A' } else { b'9' };
                    rebuilt.resize(rebuilt.len() + stretch, ch);
                    rebuilt.extend_from_slice(&old[end..]);
                    replace_bytes(payload, &rebuilt);
                } else {
                    let ep_idx = state.rand_mut().below(self.endpoints.len());
                    let mut rebuilt = Vec::new();
                    rebuilt.extend_from_slice(b"GET ");
                    rebuilt.extend_from_slice(&self.endpoints[ep_idx]);
                    rebuilt.extend_from_slice(b" HTTP/1.1\r\nHost: 192.168.0.1\r\n\r\n");
                    replace_bytes(payload, &rebuilt);
                }
            }
            _ => {
                // Repair HTTP method/request-line prefix if previous havoc corrupted it
                let old = payload.bytes();
                let valid = old.starts_with(b"GET /") || old.starts_with(b"POST /");
                if !valid {
                    let ep_idx = state.rand_mut().below(self.endpoints.len());
                    let mut rebuilt = Vec::with_capacity(old.len() + 64);
                    rebuilt.extend_from_slice(b"GET ");
                    rebuilt.extend_from_slice(&self.endpoints[ep_idx]);
                    rebuilt.push(b'?');
                    let take = old.len().min(512);
                    rebuilt.extend_from_slice(&old[..take]);
                    rebuilt.extend_from_slice(b"\r\n\r\n");
                    replace_bytes(payload, &rebuilt);
                } else {
                    // Toggle GET <-> POST while keeping the rest intact
                    let mut rebuilt = Vec::with_capacity(old.len() + 2);
                    if old.starts_with(b"GET ") {
                        rebuilt.extend_from_slice(b"POST ");
                        rebuilt.extend_from_slice(&old[4..]);
                    } else {
                        rebuilt.extend_from_slice(b"GET ");
                        rebuilt.extend_from_slice(&old[5..]);
                    }
                    replace_bytes(payload, &rebuilt);
                }
            }
        }
    }
}

fn replace_bytes(input: &mut BytesInput, data: &[u8]) {
    let capped = data.len().min(8192);
    input.resize(capped, 0);
    input.bytes_mut().copy_from_slice(&data[..capped]);
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

impl<M> Named for CoFuzzMutator<M> {
    fn name(&self) -> &Cow<'static, str> {
        &self.name
    }
}

impl<M, S> Mutator<BytesInput, S> for CoFuzzMutator<M>
where
    M: Mutator<BytesInput, S>,
    S: HasRand,
{
    fn mutate(&mut self, state: &mut S, input: &mut BytesInput) -> Result<MutationResult, Error> {
        if self.novel {
            let raw = input.bytes();
            let mut prefix = [0u8; CFG_PREFIX_LEN];
            let pcopy = raw.len().min(CFG_PREFIX_LEN);
            prefix[..pcopy].copy_from_slice(&raw[..pcopy]);

            let mut payload = if raw.len() > CFG_PREFIX_LEN {
                BytesInput::new(raw[CFG_PREFIX_LEN..].to_vec())
            } else {
                BytesInput::new(b"GET /goform/getProduct HTTP/1.1\r\n\r\n".to_vec())
            };

            let roll = state.rand_mut().below(100);
            if roll < 40 {
                self.mutate_prefix(state, &mut prefix);
            }
            if roll >= 15 {
                if state.rand_mut().below(100) < 30 {
                    self.mutate_http_structure(state, &mut payload);
                } else {
                    let _ = self.inner.mutate(state, &mut payload)?;
                }
            }

            let pbytes = payload.bytes();
            let capped_p = pbytes.len().min(8192 - CFG_PREFIX_LEN);
            let total = CFG_PREFIX_LEN + capped_p;
            input.resize(total, 0);
            let dst = input.bytes_mut();
            dst[..CFG_PREFIX_LEN].copy_from_slice(&prefix);
            dst[CFG_PREFIX_LEN..].copy_from_slice(&pbytes[..capped_p]);
            Ok(MutationResult::Mutated)
        } else if state.rand_mut().below(100) < 30 {
            self.mutate_http_structure(state, input);
            Ok(MutationResult::Mutated)
        } else {
            self.inner.mutate(state, input)
        }
    }
}
