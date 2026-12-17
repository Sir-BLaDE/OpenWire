use serde::{Deserialize, Serialize, Serializer};
use serde::ser::SerializeMap;

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GeoInfo {
    pub country_code: String,
    pub country_name: String,
    pub city: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub latitude: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub longitude: Option<f64>,
    pub is_local: bool,
}

impl GeoInfo {
    pub fn unknown() -> Self {
        Self::default()
    }
    pub fn local() -> Self {
        Self {
            country_name: "Local network".to_string(),
            is_local: true,
            ..Default::default()
        }
    }
    pub fn has_country(&self) -> bool {
        !self.country_code.is_empty()
    }
}

impl Serialize for GeoInfo {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut m = serializer.serialize_map(None)?;
        m.serialize_entry("countryCode", &self.country_code)?;
        m.serialize_entry("countryName", &self.country_name)?;
        m.serialize_entry("city", &self.city)?;
        if let Some(v) = &self.latitude {
            m.serialize_entry("latitude", v)?;
        }
        if let Some(v) = &self.longitude {
            m.serialize_entry("longitude", v)?;
        }
        m.serialize_entry("isLocal", &self.is_local)?;
        m.serialize_entry("hasCountry", &self.has_country())?;
        m.end()
    }
}
