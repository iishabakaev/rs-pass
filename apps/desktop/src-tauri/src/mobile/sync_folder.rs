use std::fs::File;
use std::io;

use rs_pass_sync_client::document_tree::DocumentTree;
use rs_pass_tauri_plugin::Mobile;
use tauri::Wry;

pub(super) struct SyncFolder(pub(super) Mobile<Wry>);

impl DocumentTree for SyncFolder {
    fn name(&self, path: &str) -> io::Result<String> {
        self.0.sync_folder_name(path)
    }

    fn directories(&self, path: &str) -> io::Result<Vec<String>> {
        self.0.sync_folder_children(path, true)
    }

    fn files(&self, path: &str) -> io::Result<Vec<String>> {
        self.0.sync_folder_children(path, false)
    }

    fn create_directories(&self, path: &str) -> io::Result<()> {
        self.0.sync_folder_mkdir(path)
    }

    fn open_read(&self, path: &str) -> io::Result<File> {
        self.0.sync_folder_open(path, false)
    }

    fn open_log(&self, path: &str) -> io::Result<File> {
        self.0.sync_folder_open(path, true)
    }

    fn stage_join(&self, path: &str) -> io::Result<(File, String)> {
        self.0.sync_folder_stage(path)
    }

    fn publish_join(&self, path: &str, token: &str) -> io::Result<()> {
        self.0.sync_folder_publish(path, token)
    }

    fn discard_join(&self, path: &str, token: &str) -> io::Result<()> {
        self.0.sync_folder_discard(path, token)
    }

    fn stage_log(&self, path: &str) -> io::Result<(File, String)> {
        self.0.sync_folder_stage_log(path)
    }

    fn publish_log(&self, path: &str, token: &str) -> io::Result<()> {
        self.0.sync_folder_publish_log(path, token)
    }

    fn discard_log(&self, path: &str, token: &str) -> io::Result<()> {
        self.0.sync_folder_discard_log(path, token)
    }
}
