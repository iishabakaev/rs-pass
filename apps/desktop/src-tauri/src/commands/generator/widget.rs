use serde::Serialize;
use specta::Type;
use tauri_specta::Event;

#[derive(Debug, Clone, Serialize, Type, Event)]
#[tauri_specta(event_name = "generator://widget-requested")]
pub struct GeneratorWidgetRequested;

#[tauri::command]
#[specta::specta]
pub fn generator_widget_take() -> bool {
    #[cfg(mobile)]
    {
        crate::mobile::widget::take()
    }
    #[cfg(not(mobile))]
    false
}
