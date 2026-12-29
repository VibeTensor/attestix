//! Object storage (S3, Azure Blob, GCS) through the `object_store` crate, with
//! the conditional writes the Python object repository needs: create only if
//! absent (S3 `If-None-Match: *`, Azure `If-None-Match: *`, GCS
//! `ifGenerationMatch=0`) and replace only if the version still matches.

use std::collections::HashMap;
use std::sync::Arc;

use futures::TryStreamExt;
use object_store::aws::AmazonS3Builder;
use object_store::azure::MicrosoftAzureBuilder;
use object_store::gcp::GoogleCloudStorageBuilder;
use object_store::path::Path as OPath;
use object_store::{ObjectStore, ObjectStoreExt, PutMode, PutOptions, PutPayload, UpdateVersion};

use crate::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub e_tag: Option<String>,
    pub version: Option<String>,
}

pub enum When {
    Always,
    Absent,
    Matches(Version),
}

pub struct Blob {
    rt: tokio::runtime::Runtime,
    store: Arc<dyn ObjectStore>,
}

const KEYS: &[(&str, &[&str])] = &[
    (
        "s3",
        &[
            "bucket",
            "endpoint",
            "region",
            "access_key_id",
            "secret_access_key",
            "allow_http",
        ],
    ),
    (
        "azure",
        &[
            "container",
            "account",
            "access_key",
            "endpoint",
            "use_emulator",
            "allow_http",
        ],
    ),
    ("gcs", &["bucket", "service_account_key"]),
];

fn be(e: object_store::Error) -> Error {
    match e {
        object_store::Error::NotImplemented { .. } | object_store::Error::NotSupported { .. } => {
            Error::Invalid("this object store endpoint does not support conditional writes".into())
        }
        e => Error::Backend(e.to_string()),
    }
}

fn flag(v: Option<&String>) -> bool {
    matches!(v.map(String::as_str), Some("true" | "1" | "yes"))
}

impl Blob {
    /// `kind` is s3, azure or gcs; `opts` holds resolved values (secrets already
    /// read from env: references by the caller). Unknown options are errors.
    pub fn open(kind: &str, opts: &HashMap<String, String>) -> Result<Self> {
        let allowed = KEYS
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, v)| *v)
            .ok_or_else(|| Error::Invalid(format!("unknown object store {kind:?}")))?;
        if let Some(bad) = opts.keys().find(|k| !allowed.contains(&k.as_str())) {
            return Err(Error::Invalid(format!("unknown {kind} option {bad:?}")));
        }
        let get = |k: &str| opts.get(k).cloned();
        let need = |k: &str| get(k).ok_or_else(|| Error::Invalid(format!("{kind} needs {k}")));
        let store: Arc<dyn ObjectStore> = match kind {
            "s3" => {
                let mut b = AmazonS3Builder::new()
                    .with_bucket_name(need("bucket")?)
                    .with_allow_http(flag(opts.get("allow_http")));
                if let Some(v) = get("endpoint") {
                    b = b.with_endpoint(v)
                }
                if let Some(v) = get("region") {
                    b = b.with_region(v)
                }
                if let Some(v) = get("access_key_id") {
                    b = b.with_access_key_id(v)
                }
                if let Some(v) = get("secret_access_key") {
                    b = b.with_secret_access_key(v)
                }
                Arc::new(b.build().map_err(be)?)
            }
            "azure" => {
                let mut b = MicrosoftAzureBuilder::new()
                    .with_container_name(need("container")?)
                    .with_allow_http(flag(opts.get("allow_http")))
                    .with_use_emulator(flag(opts.get("use_emulator")));
                if let Some(v) = get("account") {
                    b = b.with_account(v)
                }
                if let Some(v) = get("access_key") {
                    b = b.with_access_key(v)
                }
                if let Some(v) = get("endpoint") {
                    b = b.with_endpoint(v)
                }
                Arc::new(b.build().map_err(be)?)
            }
            _ => {
                let mut b = GoogleCloudStorageBuilder::new().with_bucket_name(need("bucket")?);
                if let Some(v) = get("service_account_key") {
                    b = b.with_service_account_key(v)
                }
                Arc::new(b.build().map_err(be)?)
            }
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| Error::Backend(e.to_string()))?;
        Ok(Blob { rt, store })
    }

    fn path(p: &str) -> Result<OPath> {
        OPath::parse(p).map_err(|_| Error::Invalid("invalid object path".into()))
    }

    pub fn get(&self, path: &str) -> Result<Option<(Vec<u8>, Version)>> {
        let path = Self::path(path)?;
        self.rt.block_on(async {
            match self.store.get(&path).await {
                Ok(r) => {
                    let v = Version {
                        e_tag: r.meta.e_tag.clone(),
                        version: r.meta.version.clone(),
                    };
                    Ok(Some((r.bytes().await.map_err(be)?.to_vec(), v)))
                }
                Err(object_store::Error::NotFound { .. }) => Ok(None),
                Err(e) => Err(be(e)),
            }
        })
    }

    /// Write `data`. Returns the new version, or None when the condition failed.
    pub fn put(&self, path: &str, data: Vec<u8>, when: When) -> Result<Option<Version>> {
        let path = Self::path(path)?;
        let mode = match when {
            When::Always => PutMode::Overwrite,
            When::Absent => PutMode::Create,
            When::Matches(v) => PutMode::Update(UpdateVersion {
                e_tag: v.e_tag,
                version: v.version,
            }),
        };
        let opts = PutOptions {
            mode,
            ..Default::default()
        };
        self.rt.block_on(async {
            match self
                .store
                .put_opts(&path, PutPayload::from(data), opts)
                .await
            {
                Ok(r) => Ok(Some(Version {
                    e_tag: r.e_tag,
                    version: r.version,
                })),
                Err(
                    object_store::Error::AlreadyExists { .. }
                    | object_store::Error::Precondition { .. },
                ) => Ok(None),
                Err(e) => Err(be(e)),
            }
        })
    }

    pub fn delete(&self, path: &str) -> Result<()> {
        let path = Self::path(path)?;
        self.rt.block_on(async {
            match self.store.delete(&path).await {
                Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
                Err(e) => Err(be(e)),
            }
        })
    }

    pub fn list(&self, prefix: &str) -> Result<Vec<String>> {
        let prefix = Self::path(prefix)?;
        self.rt.block_on(async {
            let metas: Vec<_> = self
                .store
                .list(Some(&prefix))
                .try_collect()
                .await
                .map_err(be)?;
            Ok(metas.into_iter().map(|m| m.location.to_string()).collect())
        })
    }
}
