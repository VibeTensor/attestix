//! The `attestix_core` extension module: the core functions at the top level,
//! anchoring, VC 2.0, evidence export and regulation packs as submodules
//! (`attestix_core.anchor`, `.vc`, `.export`, `.regpack`). One wheel for every platform instead of four.

use pyo3::prelude::*;

type Register = fn(&Bound<'_, PyModule>) -> PyResult<()>;

#[pymodule]
#[pyo3(name = "attestix_core")]
fn attestix_py(m: &Bound<'_, PyModule>) -> PyResult<()> {
    attestix_core::python::register(m)?;
    let subs: [(&str, Register); 4] = [
        ("anchor", attestix_anchor::python::register),
        ("vc", attestix_vc::python::register),
        ("export", attestix_export::python::register),
        ("regpack", attestix_regpack::python::register),
    ];
    let modules = m.py().import("sys")?.getattr("modules")?;
    for (name, register) in subs {
        let sub = PyModule::new(m.py(), name)?;
        register(&sub)?;
        m.add_submodule(&sub)?;
        // So `import attestix_core.anchor` works, not only attribute access.
        modules.set_item(format!("attestix_core.{name}"), &sub)?;
    }
    Ok(())
}
