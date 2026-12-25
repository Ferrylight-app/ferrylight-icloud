//! Collect field types during the authenticated fixture probe. Never include a
//! server-defined name or value in the report, including unrecognized keys.
use super::*;

#[derive(Default)]
pub(super) struct Shape(BTreeSet<String>);

impl Shape {
    fn field(&mut self, prefix: &str, data: &Value, path: &str) -> Result<(), Error> {
        let mut v = data;
        for key in path.split('.') {
            let Some(child) = v.get(key) else {
                return Ok(());
            };
            v = child;
        }
        let kind = match v {
            Value::String(_) => "string",
            Value::Number(_) => "number",
            Value::Bool(_) => "boolean",
            Value::Null => "null",
            _ => return Err(Error::Invalid),
        };
        self.0.insert(format!("{prefix}{path}: {kind}"));
        Ok(())
    }

    pub(super) fn observe(&mut self, op: &str, code: u64, data: &Value) -> Result<(), Error> {
        if op == "validate" {
            if code != 200 {
                return Err(Error::Denied);
            }
            self.0.insert(format!("validate HTTP {code}"));
            for path in [
                "dsInfo.dsid",
                "webservices.ckdatabasews.url",
                "webservices.photosupload.url",
            ] {
                let v = path.split('.').fold(data, |v, k| &v[k]);
                if v.as_str().is_none_or(str::is_empty) {
                    return Err(Error::Invalid);
                }
                self.field("validate ", data, path)?;
            }
        } else if matches!(op, "records/query" | "records/lookup") {
            self.field(&format!("{op} "), data, "syncToken")?;
            for row in records(data)? {
                let Some(kind @ ("CPLAsset" | "CPLMaster")) = row["recordType"].as_str() else {
                    continue;
                };
                let prefix = format!("{op} records[{kind}].");
                for path in [
                    "recordName",
                    "recordType",
                    "recordChangeTag",
                    "zoneID.zoneName",
                    "zoneID.zoneType",
                    "fields.masterRef.value.recordName",
                    "fields.assetDate.value",
                    "fields.filenameEnc.value",
                    "fields.itemType.value",
                ] {
                    self.field(&prefix, row, path)?;
                }
                for rendition in ["resOriginalRes", "resJPEGThumbRes"] {
                    for key in ["fileChecksum", "size", "downloadURL"] {
                        self.field(&prefix, row, &format!("fields.{rendition}.value.{key}"))?;
                    }
                }
            }
        }
        Ok(())
    }
}

impl<S: Store> Cloud<S> {
    /// Return the ordered, value-free mobile contract after verified reads.
    /// The caller must defer printing it until any requested write succeeds.
    pub fn test_contract_report(&mut self) -> Result<String, Error> {
        self.shape = Some(Shape::default());
        let result = self.test_contract();
        let shape = self.shape.take().ok_or(Error::Invalid)?.0;
        result?;
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Report {
            status: &'static str,
            exit_code: u8,
            step: &'static str,
            reason: &'static str,
            shape: BTreeSet<String>,
        }
        serde_json::to_string(&Report {
            status: "ok",
            exit_code: 0,
            step: "done",
            reason: "",
            shape,
        })
        .map_err(|_| Error::Invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_observed_fields_and_approved_names() {
        let mut shape = Shape::default();
        for v in [json!(123), json!("private")] {
            shape.observe("records/query",200,&json!({"records":[{"recordType":"CPLAsset","private":"private","fields":{"assetDate":{"value":v}}},{"recordType":"private"}]})).unwrap();
        }
        assert_eq!(shape.0.len(), 3);
        assert!(shape
            .0
            .contains("records/query records[CPLAsset].fields.assetDate.value: number"));
        assert!(shape
            .0
            .contains("records/query records[CPLAsset].fields.assetDate.value: string"));
        assert!(shape.0.iter().all(|s| !s.contains("private")));
        assert!(shape
            .observe("validate", 200, &json!({"dsInfo":{"dsid":true}}))
            .is_err());
        assert!(shape.observe("validate", 204, &json!({})).is_err());
    }
}
