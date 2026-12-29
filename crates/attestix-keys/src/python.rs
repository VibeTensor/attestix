//! `attestix_core.keys`: the KeyProvider contract for Python. A `Key` never
//! hands out private bytes; errors are RuntimeError("<kind>: <message>") with
//! kind one of unavailable, auth, unsupported, invalid.

use std::path::Path;

use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};

use crate::{local, pkcs11, vault, x509, Algorithm, KeyError, KeyProvider, PublicKey};

fn e(err: KeyError) -> PyErr {
    PyRuntimeError::new_err(err.to_string())
}

fn alg(name: &str) -> PyResult<Algorithm> {
    Algorithm::parse(name).map_err(e)
}

#[pyclass(frozen, name = "Key", module = "attestix_core.keys")]
pub struct PyKey {
    inner: Box<dyn KeyProvider>,
}

#[pymethods]
impl PyKey {
    /// {"id", "alg", "exportable", "hardware", "provider"}
    fn describe<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let i = self.inner.describe();
        let d = PyDict::new(py);
        d.set_item("id", i.id)?;
        d.set_item("alg", i.algorithm.name())?;
        d.set_item("exportable", i.exportable)?;
        d.set_item("hardware", i.hardware)?;
        d.set_item("provider", i.provider)?;
        Ok(d)
    }
    #[getter]
    fn alg(&self) -> &'static str {
        self.inner.public_key().algorithm.name()
    }
    /// Raw public key: 32 bytes (EdDSA) or SEC1 compressed (ES256, ES256K).
    fn public_key<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.inner.public_key().bytes)
    }
    fn did_key(&self) -> String {
        self.inner.public_key().did_key()
    }
    fn sign<'py>(&self, py: Python<'py>, message: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let sig = py.detach(|| self.inner.sign(message)).map_err(e)?;
        Ok(PyBytes::new(py, &sig))
    }
    fn wrap<'py>(&self, py: Python<'py>, data_key: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let b = py.detach(|| self.inner.wrap(data_key)).map_err(e)?;
        Ok(PyBytes::new(py, &b))
    }
    fn unwrap<'py>(&self, py: Python<'py>, blob: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let b = py.detach(|| self.inner.unwrap(blob)).map_err(e)?;
        Ok(PyBytes::new(py, &b))
    }
    fn __repr__(&self) -> String {
        let i = self.inner.describe();
        format!(
            "<attestix_core.keys.Key provider={} alg={} id={}>",
            i.provider,
            i.algorithm.name(),
            i.id
        )
    }
}

fn wrap(k: impl KeyProvider + 'static) -> PyKey {
    PyKey { inner: Box::new(k) }
}

/// Open a local key file (any format); with `create_alg`, create it when absent.
#[pyfunction]
#[pyo3(signature = (path, password=None, create_alg=None))]
fn open_local(
    py: Python<'_>,
    path: &str,
    password: Option<String>,
    create_alg: Option<&str>,
) -> PyResult<PyKey> {
    let p = Path::new(path);
    let create = create_alg.map(alg).transpose()?;
    py.detach(|| {
        if let Some(a) = create {
            if !p.exists() {
                match local::LocalKey::create(p, a, password.as_deref()) {
                    Ok(k) => return Ok(k),
                    // Another process created it first: use theirs.
                    Err(KeyError::Unavailable(_)) if p.exists() => {}
                    Err(err) => return Err(err),
                }
            }
        }
        local::LocalKey::open(p, password.as_deref())
    })
    .map(wrap)
    .map_err(e)
}

/// "v2", "legacy-fernet" or "legacy-plaintext".
#[pyfunction]
fn local_format(path: &str) -> PyResult<&'static str> {
    Ok(match local::file_format(Path::new(path)).map_err(e)? {
        local::Format::V2 => "v2",
        local::Format::LegacyFernet => "legacy-fernet",
        local::Format::LegacyPlaintext => "legacy-plaintext",
    })
}

/// Rewrite a key file in v2 after checking it decrypts to the same key.
#[pyfunction]
fn upgrade_local(py: Python<'_>, path: &str, password: String) -> PyResult<bool> {
    py.detach(|| local::upgrade(Path::new(path), &password))
        .map_err(e)
}

/// The v2 envelope (JSON text) for a raw private key, e.g. an agent key the
/// caller already holds. Returns no key material in clear.
#[pyfunction]
fn seal_secret(py: Python<'_>, alg_name: &str, raw: Vec<u8>, password: String) -> PyResult<String> {
    let a = alg(alg_name)?;
    let raw = zeroize::Zeroizing::new(raw);
    py.detach(|| local::seal_bytes(a, &raw, &password))
        .map(|v| v.to_string())
        .map_err(e)
}

#[pyfunction]
#[pyo3(signature = (addr, token, key, version=None, wrap_key=None, allow_http=false))]
fn vault_transit(
    py: Python<'_>,
    addr: &str,
    token: String,
    key: &str,
    version: Option<u64>,
    wrap_key: Option<&str>,
    allow_http: bool,
) -> PyResult<PyKey> {
    let token = zeroize::Zeroizing::new(token);
    py.detach(|| vault::VaultTransit::open(addr, &token, key, version, wrap_key, allow_http))
        .map(wrap)
        .map_err(e)
}

#[pyfunction]
fn pkcs11_open(
    py: Python<'_>,
    module: &str,
    token: &str,
    pin: String,
    label: &str,
) -> PyResult<PyKey> {
    let pin = zeroize::Zeroizing::new(pin);
    py.detach(|| pkcs11::Pkcs11Key::open(Path::new(module), token, &pin, label))
        .map(wrap)
        .map_err(e)
}

#[pyfunction]
fn pkcs11_generate(
    py: Python<'_>,
    module: &str,
    token: &str,
    pin: String,
    label: &str,
    alg_name: &str,
) -> PyResult<()> {
    let a = alg(alg_name)?;
    let pin = zeroize::Zeroizing::new(pin);
    py.detach(|| pkcs11::generate(Path::new(module), token, &pin, label, a))
        .map_err(e)
}

#[pyfunction]
fn pkcs11_mechanisms(module: &str, token: &str) -> PyResult<Vec<&'static str>> {
    pkcs11::mechanisms(Path::new(module), token).map_err(e)
}

/// Verify with no provider involved (ES256K included).
#[pyfunction]
fn verify(alg_name: &str, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    match Algorithm::parse(alg_name).and_then(|a| PublicKey::new(a, public_key)) {
        Ok(pk) => crate::verify(&pk, message, signature),
        Err(_) => false,
    }
}

#[pyfunction]
fn did_key(alg_name: &str, public_key: &[u8]) -> PyResult<String> {
    Ok(PublicKey::new(alg(alg_name)?, public_key)
        .map_err(e)?
        .did_key())
}

/// (alg, raw public key) of a did:key.
#[pyfunction]
fn did_key_decode<'py>(
    py: Python<'py>,
    did: &str,
) -> PyResult<(&'static str, Bound<'py, PyBytes>)> {
    let pk = PublicKey::from_did_key(did).map_err(e)?;
    Ok((pk.algorithm.name(), PyBytes::new(py, &pk.bytes)))
}

#[pyfunction]
fn thumbprint(alg_name: &str, public_key: &[u8]) -> PyResult<String> {
    Ok(PublicKey::new(alg(alg_name)?, public_key)
        .map_err(e)?
        .thumbprint())
}

/// Raw ECDSA r || s folded to low-S (cloud providers do not promise low-S).
#[pyfunction]
fn low_s<'py>(py: Python<'py>, alg_name: &str, rs: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    Ok(PyBytes::new(
        py,
        &crate::low_s(alg(alg_name)?, rs).map_err(e)?,
    ))
}

/// Resolve a did:x509 against the verifier's own trust roots. Returns the DID
/// document as JSON text, or raises RuntimeError("invalid: ...").
#[pyfunction]
fn x509_resolve(
    did: &str,
    chain_der: Vec<Vec<u8>>,
    roots_der: Vec<Vec<u8>>,
    unix_time: u64,
) -> PyResult<String> {
    x509::resolve(did, &chain_der, &roots_der, unix_time)
        .map(|v| v.to_string())
        .map_err(e)
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyKey>()?;
    for f in [
        wrap_pyfunction!(open_local, m)?,
        wrap_pyfunction!(local_format, m)?,
        wrap_pyfunction!(upgrade_local, m)?,
        wrap_pyfunction!(seal_secret, m)?,
        wrap_pyfunction!(vault_transit, m)?,
        wrap_pyfunction!(pkcs11_open, m)?,
        wrap_pyfunction!(pkcs11_generate, m)?,
        wrap_pyfunction!(pkcs11_mechanisms, m)?,
        wrap_pyfunction!(verify, m)?,
        wrap_pyfunction!(did_key, m)?,
        wrap_pyfunction!(did_key_decode, m)?,
        wrap_pyfunction!(thumbprint, m)?,
        wrap_pyfunction!(low_s, m)?,
        wrap_pyfunction!(x509_resolve, m)?,
    ] {
        m.add_function(f)?;
    }
    m.add(
        "ALGORITHMS",
        vec![crate::EDDSA, crate::ES256, crate::ES256K, crate::MLDSA65],
    )?;
    Ok(())
}
