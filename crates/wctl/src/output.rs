use comfy_table::{ContentArrangement, Table, presets::UTF8_FULL_CONDENSED};

pub fn table<const N: usize>(header: [&str; N], rows: impl IntoIterator<Item = [String; N]>) -> String {
    let mut table = Table::new();
    table.load_style(UTF8_FULL_CONDENSED).set_content_arrangement(ContentArrangement::Dynamic).set_header(header);
    for row in rows {
        table.add_row(row);
    }
    table.to_string()
}

pub fn join(values: &[String]) -> String {
    values.join(", ")
}

pub fn labels_json(labels: &serde_json::Value) -> String {
    labels.as_object().map_or_default(|m| {
        m.iter().map(|(k, v)| format!("{k}={}", v.as_str().unwrap_or_default())).collect::<Vec<_>>().join(", ")
    })
}
