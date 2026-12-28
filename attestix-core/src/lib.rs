//! Attestix verification core. Pure Rust; the Python bindings below are built by
//! maturin with `--features python` and imported as `attestix_core`.

pub mod merkle;
pub mod privacy;
pub mod verify;

#[cfg(feature = "python")]
pub mod python {
    use crate::{merkle, privacy, verify};
    use pyo3::exceptions::PyValueError;
    use pyo3::prelude::*;
    use pyo3::types::PyBytes;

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
        Ok(())
    }
}
