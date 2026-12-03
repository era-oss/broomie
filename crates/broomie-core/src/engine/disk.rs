use std::path::PathBuf;
use std::sync::Arc;

use broomie_analyzer::{
    BrokenFilesReport, DuplicateReport, HygieneScanReport, LargeOldFilter, MediaDuplicateReport,
    collect_hidden_space_insights, find_broken_and_mismatched_files, find_duplicates,
    find_empty_and_broken, find_large_old_files, find_media_duplicates, scan_disk_tree,
};
use broomie_storage::StorageDb;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::error::BroomieError;
use crate::events::CoreEvent;
use crate::media_cache::StorageMediaHashCache;

use super::RealCoreBackend;

impl RealCoreBackend {
    pub(super) async fn cmd_scan_disk(
        &self,
        root: PathBuf,
        max_depth: Option<usize>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let cancel_bg = cancel.clone();
        let tree =
            tokio::task::spawn_blocking(move || scan_disk_tree(&root, max_depth, &cancel_bg))
                .await
                .map_err(|e| BroomieError::Other(format!("disk scan join error: {e}")))??;
        Self::emit(&events, CoreEvent::DiskTreeReady(tree)).await;
        Ok(())
    }

    pub(super) async fn cmd_list_hidden_space_insights(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let paths = self.paths.clone();
        let insights = tokio::task::spawn_blocking(move || collect_hidden_space_insights(&paths))
            .await
            .map_err(|e| BroomieError::Other(format!("hidden space insights join error: {e}")))?;
        Self::emit(&events, CoreEvent::HiddenSpaceInsightsReady(insights)).await;
        Ok(())
    }

    pub(super) async fn cmd_find_large_old(
        &self,
        root: PathBuf,
        filter: LargeOldFilter,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let cancel_bg = cancel.clone();
        let entries =
            tokio::task::spawn_blocking(move || find_large_old_files(&root, &filter, &cancel_bg))
                .await
                .map_err(|e| BroomieError::Other(format!("large/old join error: {e}")))??;
        Self::emit(&events, CoreEvent::LargeOldReady(entries)).await;
        Ok(())
    }

    pub(super) async fn cmd_find_duplicates(
        &self,
        root: PathBuf,
        min_size_bytes: u64,
        include_empty_broken: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let cancel_bg = cancel.clone();
        let (duplicates, hygiene) = tokio::task::spawn_blocking(
            move || -> Result<(DuplicateReport, HygieneScanReport), BroomieError> {
                let dupes = find_duplicates(&root, min_size_bytes, &cancel_bg)?;
                let hyg = if include_empty_broken {
                    find_empty_and_broken(&root, &cancel_bg)?
                } else {
                    HygieneScanReport::default()
                };
                Ok((dupes, hyg))
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("duplicates join error: {e}")))??;

        Self::emit(
            &events,
            CoreEvent::DuplicatesReady {
                duplicates,
                hygiene,
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_find_media_duplicates(
        &self,
        root: PathBuf,
        max_hamming_distance: u32,
        include_video: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let existing_storage = self.storage.clone();
        let read_only = self.read_only;
        let db_path = self.paths.broomie_telemetry_db();
        let cancel_bg = cancel.clone();
        let report =
            tokio::task::spawn_blocking(move || -> Result<MediaDuplicateReport, BroomieError> {
                let storage = if let Some(db) = existing_storage {
                    Some(db)
                } else if read_only {
                    StorageDb::open_read_only(&db_path)?.map(Arc::new)
                } else {
                    Some(Arc::new(StorageDb::open(&db_path)?))
                };
                let cache = StorageMediaHashCache::new(storage, read_only);
                Ok(find_media_duplicates(
                    &root,
                    max_hamming_distance,
                    include_video,
                    Some(&cache),
                    &cancel_bg,
                )?)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("media duplicates join error: {e}")))??;

        Self::emit(&events, CoreEvent::MediaDuplicatesReady(report)).await;
        Ok(())
    }

    pub(super) async fn cmd_scan_broken_files(
        &self,
        root: PathBuf,
        check_bad_extensions: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let cancel_bg = cancel.clone();
        let report =
            tokio::task::spawn_blocking(move || -> Result<BrokenFilesReport, BroomieError> {
                Ok(find_broken_and_mismatched_files(
                    &root,
                    check_bad_extensions,
                    &cancel_bg,
                )?)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("broken files join error: {e}")))??;

        Self::emit(&events, CoreEvent::BrokenFilesReady(report)).await;
        Ok(())
    }
}
