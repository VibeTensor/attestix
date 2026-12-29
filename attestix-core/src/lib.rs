//! Attestix verification core. Pure Rust; the Python bindings below are built by
//! maturin with `--features python` and imported as `attestix_core`.

pub mod canonical;
pub mod chain;
pub mod decision;
pub mod merkle;
pub mod privacy;
pub mod strict;
pub mod sig;
pub mod verify;

#[cfg(feature = "python")]
pub mod python {
    use crate::{canonical, chain, decision, merkle, privacy, verify};
    use pyo3::exceptions::PyValueError;
    use pyo3::prelude::*;
    use pyo3::types::{PyBool, PyBytes, PyDict, PyFloat, PyInt, PyList, PyString};

    fn hash(b: &[u8]) -> PyResult<merkle::Hash> {
        b.try_into()
            .map_err(|_| PyValueError::new_err("hashes must be 32 bytes"))
    }

    fn hashes(v: &[Vec<u8>]) -> PyResult<Vec<merkle::Hash>> {
        v.iter().map(|b| hash(b)).collect()
    }

    fn out<'py>(py: Python<'py>, v: Vec<merkle::Hash>) -> Vec<Bound<'py, PyBytes>> {
        v.iter().map(|h| PyBytes::new(py, h)).collect()
    }

    /// RFC 9162 root over raw leaf data (each leaf is hashed with the 0x00 prefix).
    #[pyfunction]
    fn merkle_root(py: Python<'_>, leaves: Vec<Vec<u8>>) -> Bound<'_, PyBytes> {
        PyBytes::new(py, &merkle::root_of(&merkle::leaf_hashes(&leaves)))
    }

    /// Append raw leaf data to the compact range of a `size`-leaf tree.
    #[pyfunction]
    fn merkle_append(
        py: Python<'_>,
        frontier: Vec<Vec<u8>>,
        size: u64,
        leaf: Vec<u8>,
    ) -> PyResult<Vec<Bound<'_, PyBytes>>> {
        let mut f = hashes(&frontier)?;
        if f.len() as u32 != size.count_ones() {
            return Err(PyValueError::new_err("frontier does not match size"));
        }
        merkle::frontier_push(&mut f, size, merkle::leaf_hash(&leaf));
        Ok(out(py, f))
    }

    #[pyfunction]
    fn merkle_frontier_root(
        py: Python<'_>,
        frontier: Vec<Vec<u8>>,
    ) -> PyResult<Bound<'_, PyBytes>> {
        Ok(PyBytes::new(
            py,
            &merkle::frontier_root(&hashes(&frontier)?),
        ))
    }

    #[pyfunction]
    fn inclusion_proof(
        py: Python<'_>,
        leaves: Vec<Vec<u8>>,
        index: usize,
    ) -> PyResult<Vec<Bound<'_, PyBytes>>> {
        merkle::inclusion_proof(&merkle::leaf_hashes(&leaves), index)
            .map(|p| out(py, p))
            .ok_or_else(|| PyValueError::new_err("index out of range"))
    }

    #[pyfunction]
    fn verify_inclusion(
        leaf: &[u8],
        index: u64,
        size: u64,
        proof: Vec<Vec<u8>>,
        root: &[u8],
    ) -> PyResult<bool> {
        Ok(merkle::verify_inclusion(
            &merkle::leaf_hash(leaf),
            index,
            size,
            &hashes(&proof)?,
            &hash(root)?,
        ))
    }

    #[pyfunction]
    fn consistency_proof(
        py: Python<'_>,
        leaves: Vec<Vec<u8>>,
        old_size: usize,
    ) -> PyResult<Vec<Bound<'_, PyBytes>>> {
        merkle::consistency_proof(&merkle::leaf_hashes(&leaves), old_size)
            .map(|p| out(py, p))
            .ok_or_else(|| PyValueError::new_err("old_size must be between 1 and len(leaves)"))
    }

    #[pyfunction]
    fn verify_consistency(
        old_size: u64,
        new_size: u64,
        old_root: &[u8],
        new_root: &[u8],
        proof: Vec<Vec<u8>>,
    ) -> PyResult<bool> {
        Ok(merkle::verify_consistency(
            old_size,
            new_size,
            &hash(old_root)?,
            &hash(new_root)?,
            &hashes(&proof)?,
        ))
    }

    /// Returns (status, tree_size, detail). Status is one of verified, truncated,
    /// mismatch, bad_signature, wrong_log, malformed.
    #[pyfunction]
    fn check_checkpoint(
        checkpoint_json: &str,
        public_key: &[u8],
        log_id: &str,
        leaves: Vec<Vec<u8>>,
    ) -> (&'static str, u64, String) {
        let (status, size, detail) =
            verify::check_log(checkpoint_json, public_key, log_id, &leaves);
        (status.as_str(), size, detail)
    }

    /// Returns (tree_size, root_hash, log_id); raises ValueError if the signature fails.
    #[pyfunction]
    fn checkpoint_head(
        checkpoint_json: &str,
        public_key: &[u8],
    ) -> PyResult<(u64, String, String)> {
        verify::checkpoint_head(checkpoint_json, public_key).map_err(PyValueError::new_err)
    }

    /// Returns (redacted_text, number_of_matches).
    #[pyfunction]
    #[pyo3(signature = (text, extra_patterns=Vec::new()))]
    fn redact(text: &str, extra_patterns: Vec<String>) -> PyResult<(String, usize)> {
        privacy::redact(text, &extra_patterns).map_err(PyValueError::new_err)
    }

    #[pyfunction]
    fn commit<'py>(py: Python<'py>, salt: &[u8], payload: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let h = privacy::commit(salt, payload).map_err(PyValueError::new_err)?;
        Ok(PyBytes::new(py, &h))
    }

    #[pyfunction]
    fn seal<'py>(
        py: Python<'py>,
        key: &[u8],
        plaintext: &[u8],
        aad: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let out = privacy::seal(key, plaintext, aad).map_err(PyValueError::new_err)?;
        Ok(PyBytes::new(py, &out))
    }

    #[pyfunction]
    fn open<'py>(
        py: Python<'py>,
        key: &[u8],
        sealed: &[u8],
        aad: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let out = privacy::open(key, sealed, aad).map_err(PyValueError::new_err)?;
        Ok(PyBytes::new(py, &out))
    }

    #[pyfunction]
    fn dsse_pae<'py>(py: Python<'py>, payload_type: &str, payload: &[u8]) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &verify::pae(payload_type, payload))
    }

    /// Returns (payload_type, payload); raises ValueError if no signature verifies.
    #[pyfunction]
    fn dsse_verify<'py>(
        py: Python<'py>,
        envelope_json: &str,
        public_key: &[u8],
    ) -> PyResult<(String, Bound<'py, PyBytes>)> {
        let (t, p) =
            verify::dsse_verify(envelope_json, public_key).map_err(PyValueError::new_err)?;
        Ok((t, PyBytes::new(py, &p)))
    }

    // Deeper values go to the Python path (and its own recursion limit).
    const CANONICAL_MAX_DEPTH: usize = 100;

    /// The Attestix canonical bytes of a JSON value, byte-identical to
    /// `attestix.auth.crypto` (see `canonical.rs`). None when the value holds
    /// anything but exact dict, list, str, int, float, bool and None, a key that
    /// is not a str or collides with another after NFC, a non-finite float, a
    /// lone surrogate or nesting deeper than 100: the Python path then gives
    /// the bytes or the error.
    #[pyfunction]
    fn canonical_json<'py>(
        py: Python<'py>,
        value: &Bound<'py, PyAny>,
    ) -> Option<Bound<'py, PyBytes>> {
        let mut out = Vec::with_capacity(512);
        canon(py, value, &mut out, 0, &mut None)?;
        Some(PyBytes::new(py, &out))
    }

    /// NFC through Python's own unicodedata, so the Unicode version matches.
    fn nfc<'py>(
        py: Python<'py>,
        s: &Bound<'py, PyString>,
        normalize: &mut Option<Bound<'py, PyAny>>,
    ) -> Option<String> {
        let raw = s.to_str().ok()?;
        if raw.is_ascii() {
            return Some(raw.to_owned());
        }
        if normalize.is_none() {
            *normalize = Some(py.import("unicodedata").ok()?.getattr("normalize").ok()?);
        }
        let composed = normalize.as_ref()?.call1(("NFC", s)).ok()?;
        let composed = composed.cast_exact::<PyString>().ok()?;
        composed.to_str().ok().map(str::to_owned)
    }

    fn push_text(out: &mut Vec<u8>, text: &Bound<'_, PyString>) -> Option<()> {
        out.extend_from_slice(text.to_str().ok()?.as_bytes());
        Some(())
    }

    fn canon<'py>(
        py: Python<'py>,
        v: &Bound<'py, PyAny>,
        out: &mut Vec<u8>,
        depth: usize,
        normalize: &mut Option<Bound<'py, PyAny>>,
    ) -> Option<()> {
        if depth > CANONICAL_MAX_DEPTH {
            return None;
        }
        if v.is_none() {
            out.extend_from_slice(b"null");
        } else if v.is_exact_instance_of::<PyBool>() {
            out.extend_from_slice(if v.is_truthy().ok()? {
                b"true"
            } else {
                b"false"
            });
        } else if v.is_exact_instance_of::<PyInt>() {
            match v.extract::<i64>() {
                Ok(n) => out.extend_from_slice(n.to_string().as_bytes()),
                Err(_) => push_text(out, &v.str().ok()?)?,
            }
        } else if let Ok(f) = v.cast_exact::<PyFloat>() {
            let x = f.value();
            if !x.is_finite() {
                return None;
            }
            if x == x.trunc() && !(x == 0.0 && x.is_sign_negative()) {
                // A whole float is written as the integer int(x) gives.
                if x.abs() < 9.0e18 {
                    out.extend_from_slice((x as i64).to_string().as_bytes());
                } else {
                    push_text(out, &py.get_type::<PyInt>().call1((f,)).ok()?.str().ok()?)?;
                }
            } else {
                // json.dumps writes float.__repr__.
                push_text(out, &f.repr().ok()?)?;
            }
        } else if let Ok(s) = v.cast_exact::<PyString>() {
            canonical::push_str(out, &nfc(py, s, normalize)?);
        } else if let Ok(list) = v.cast_exact::<PyList>() {
            out.push(b'[');
            for (i, item) in list.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                canon(py, &item, out, depth + 1, normalize)?;
            }
            out.push(b']');
        } else if let Ok(dict) = v.cast_exact::<PyDict>() {
            let mut items = Vec::with_capacity(dict.len());
            for (k, val) in dict.iter() {
                items.push((nfc(py, k.cast_exact::<PyString>().ok()?, normalize)?, val));
            }
            // Code point order is UTF-8 byte order.
            items.sort_by(|a, b| a.0.cmp(&b.0));
            if items.windows(2).any(|w| w[0].0 == w[1].0) {
                return None;
            }
            out.push(b'{');
            for (i, (k, val)) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                canonical::push_str(out, k);
                out.push(b':');
                canon(py, val, out, depth + 1, normalize)?;
            }
            out.push(b'}');
        } else {
            return None;
        }
        Some(())
    }

    /// Ed25519 (strict RFC 8032) over raw bytes; False for malformed input.
    #[pyfunction]
    fn ed25519_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        canonical::ed25519_verify(public_key, message, signature)
    }

    fn revs(r: &Option<Vec<String>>) -> Option<&[String]> {
        r.as_deref()
    }

    /// Offline verification of a delegation v2 chain; returns the result as
    /// JSON text (see `chain.rs`). `revocations=None` means not requested.
    #[pyfunction]
    #[pyo3(signature = (token, roots, revocations, now, expected_audience=None))]
    fn chain_verify(
        token: &str,
        roots: Vec<String>,
        revocations: Option<Vec<String>>,
        now: i64,
        expected_audience: Option<String>,
    ) -> String {
        chain::verify_json(
            token,
            &roots,
            revs(&revocations),
            now,
            expected_audience.as_deref(),
        )
        .to_string()
    }

    /// `chain_verify` plus the check of a structured call against every hop's
    /// constraint set; the result's `call.budgets` must be charged by the caller.
    #[pyfunction]
    #[pyo3(signature = (token, roots, revocations, now, expected_audience, request_json, call_json))]
    fn chain_check_call(
        token: &str,
        roots: Vec<String>,
        revocations: Option<Vec<String>>,
        now: i64,
        expected_audience: Option<String>,
        request_json: &str,
        call_json: &str,
    ) -> String {
        chain::check_call_json(
            token,
            &roots,
            revs(&revocations),
            now,
            expected_audience.as_deref(),
            request_json,
            call_json,
        )
        .to_string()
    }

    /// None when `child_json` narrows `parent_json` (either may be None), else
    /// (reason_code, reason). Also refuses a malformed or unknown member.
    #[pyfunction]
    fn cst_problem(
        parent_json: Option<&str>,
        child_json: Option<&str>,
    ) -> Option<(String, String)> {
        let read = |t: Option<&str>| -> Result<
            Option<serde_json::Map<String, serde_json::Value>>,
            (&'static str, String),
        > {
            match t {
                None => Ok(None),
                Some(t) => {
                    let v = crate::strict::parse(t.as_bytes(), 64 * 1024, 4, false)
                        .map_err(|e| ("malformed", e))?;
                    chain::constraints(&v).map(Some)
                }
            }
        };
        let res = read(parent_json)
            .and_then(|p| read(child_json).map(|c| (p, c)))
            .and_then(|(p, c)| chain::narrows(p.as_ref(), c.as_ref()));
        res.err().map(|(c, r)| (c.to_string(), r))
    }

    /// "sha256:<hex>" of the RFC 8785 bytes of JSON text; refuses repeated
    /// keys and integers outside I-JSON.
    #[pyfunction]
    fn jcs_digest(json_text: &str) -> PyResult<String> {
        decision::digest(json_text.as_bytes()).map_err(PyValueError::new_err)
    }

    #[pyfunction]
    fn decision_signing_bytes<'py>(
        py: Python<'py>,
        record_json: &str,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let b = decision::signing_bytes(record_json.as_bytes()).map_err(PyValueError::new_err)?;
        Ok(PyBytes::new(py, &b))
    }

    #[pyfunction]
    fn decision_record_hash(record_json: &str) -> PyResult<String> {
        decision::record_hash(record_json.as_bytes()).map_err(PyValueError::new_err)
    }

    /// Verifies a decision log (JSON Lines); returns the result as JSON text.
    #[pyfunction]
    fn decision_log_verify(text: &str, operators: Vec<String>) -> String {
        decision::verify_log(text, &operators).to_string()
    }

    /// Verifies an approval grant against the call binding; JSON text result.
    #[pyfunction]
    fn approval_verify(
        token: &str,
        approvers: Vec<String>,
        binding_json: &str,
        now: i64,
    ) -> String {
        decision::verify_approval(token, &approvers, binding_json, now).to_string()
    }

    /// Verify a raw signature under a JOSE algorithm name ("EdDSA" or "ES256");
    /// the key must belong to that algorithm. False for malformed input.
    #[pyfunction]
    fn verify_signature(alg: &str, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        crate::sig::verify(alg, public_key, message, signature)
    }

    /// The JOSE algorithm a raw public key belongs to, or None.
    #[pyfunction]
    fn key_alg(public_key: &[u8]) -> Option<&'static str> {
        crate::sig::alg_of_key(public_key)
    }

    /// Adds this crate's functions to `m` (the `attestix_core` wheel calls it).
    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add("CHECKPOINT_TYPE", verify::CHECKPOINT_TYPE)?;
        m.add("__version__", env!("CARGO_PKG_VERSION"))?;
        m.add_function(wrap_pyfunction!(merkle_root, m)?)?;
        m.add_function(wrap_pyfunction!(merkle_append, m)?)?;
        m.add_function(wrap_pyfunction!(merkle_frontier_root, m)?)?;
        m.add_function(wrap_pyfunction!(inclusion_proof, m)?)?;
        m.add_function(wrap_pyfunction!(verify_inclusion, m)?)?;
        m.add_function(wrap_pyfunction!(consistency_proof, m)?)?;
        m.add_function(wrap_pyfunction!(verify_consistency, m)?)?;
        m.add_function(wrap_pyfunction!(check_checkpoint, m)?)?;
        m.add_function(wrap_pyfunction!(checkpoint_head, m)?)?;
        m.add_function(wrap_pyfunction!(redact, m)?)?;
        m.add_function(wrap_pyfunction!(commit, m)?)?;
        m.add_function(wrap_pyfunction!(seal, m)?)?;
        m.add_function(wrap_pyfunction!(open, m)?)?;
        m.add_function(wrap_pyfunction!(dsse_pae, m)?)?;
        m.add_function(wrap_pyfunction!(dsse_verify, m)?)?;
        m.add_function(wrap_pyfunction!(canonical_json, m)?)?;
        m.add_function(wrap_pyfunction!(ed25519_verify, m)?)?;
        m.add_function(wrap_pyfunction!(chain_verify, m)?)?;
        m.add_function(wrap_pyfunction!(chain_check_call, m)?)?;
        m.add_function(wrap_pyfunction!(cst_problem, m)?)?;
        m.add_function(wrap_pyfunction!(jcs_digest, m)?)?;
        m.add_function(wrap_pyfunction!(decision_signing_bytes, m)?)?;
        m.add_function(wrap_pyfunction!(decision_record_hash, m)?)?;
        m.add_function(wrap_pyfunction!(decision_log_verify, m)?)?;
        m.add_function(wrap_pyfunction!(approval_verify, m)?)?;
        m.add_function(wrap_pyfunction!(verify_signature, m)?)?;
        m.add_function(wrap_pyfunction!(key_alg, m)?)?;
        Ok(())
    }
}
