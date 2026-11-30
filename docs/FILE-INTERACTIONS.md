# File-by-file interactions

Generated from the real `use` / `import` lines and route tables, so it matches the code. See `ARCHITECTURE.md` for the story behind it.
Regenerate after big changes with `python docs/gen_interactions.py`.

## 1. Rust modules (`backend/src`)

`A uses B` = file A calls code that lives in file B.

| File | Uses | Used by |
|---|---|---|
| `agent.rs` | `aiguard.rs`, `config.rs`, `integrity.rs`, `intel_client.rs`, `portwatch.rs`, `registry.rs`, `regtree.rs`, `regwatch.rs`, `schedules.rs`, `settings.rs`, `state.rs` | `service.rs` |
| `aiguard.rs` | `intel_client.rs`, `settings.rs`, `state.rs`, `util.rs` | `agent.rs`, `api.rs` |
| `alert.rs` | `util.rs` | - |
| `api.rs` | `aiguard.rs`, `appupdates.rs`, `dns.rs`, `downloads.rs`, `events.rs`, `filescan.rs`, `firewall.rs`, `intel_client.rs`, `logs.rs`, `netwatch.rs`, `ports.rs`, `portwatch.rs`, `settings.rs`, `state.rs`, `threat.rs`, `util.rs` | - |
| `appupdates.rs` | `state.rs`, `util.rs` | `api.rs` |
| `cli.rs` | `util.rs` | - |
| `collector.rs` | `netwatch.rs`, `state.rs`, `util.rs` | - |
| `config.rs` | - | `agent.rs`, `downloads.rs`, `settings.rs`, `state.rs` |
| `dns.rs` | - | `api.rs` |
| `downloads.rs` | `config.rs`, `fileinfo.rs`, `filescan.rs`, `settings.rs`, `state.rs`, `util.rs` | `api.rs`, `filescan.rs`, `state.rs` |
| `events.rs` | `util.rs` | `api.rs` |
| `fileinfo.rs` | `util.rs` | `downloads.rs`, `integrity.rs`, `intel_client.rs` |
| `filescan.rs` | `downloads.rs`, `intel_client.rs`, `state.rs`, `util.rs` | `api.rs`, `downloads.rs`, `state.rs` |
| `firewall.rs` | `state.rs`, `util.rs` | `api.rs`, `ports.rs`, `state.rs` |
| `folders.rs` | `registry.rs` | `registry.rs` |
| `integrity.rs` | `fileinfo.rs`, `settings.rs`, `state.rs`, `util.rs` | `agent.rs`, `state.rs` |
| `intel_client.rs` | `fileinfo.rs` | `agent.rs`, `aiguard.rs`, `api.rs`, `filescan.rs`, `regtree.rs`, `software.rs` |
| `isolation.rs` | `util.rs` | - |
| `logs.rs` | `util.rs` | `api.rs`, `state.rs` |
| `main.rs` | - | - |
| `netwatch.rs` | `settings.rs`, `state.rs`, `util.rs` | `api.rs`, `collector.rs` |
| `ports.rs` | `firewall.rs` | `api.rs` |
| `portwatch.rs` | `settings.rs`, `state.rs`, `util.rs` | `agent.rs`, `api.rs` |
| `registry.rs` | `folders.rs`, `settings.rs`, `state.rs`, `util.rs` | `agent.rs`, `folders.rs`, `regtree.rs`, `regwatch.rs`, `state.rs`, `threat.rs` |
| `regtree.rs` | `intel_client.rs`, `registry.rs`, `settings.rs`, `state.rs`, `util.rs` | `agent.rs` |
| `regwatch.rs` | `registry.rs`, `settings.rs`, `state.rs`, `util.rs` | `agent.rs` |
| `schedules.rs` | `settings.rs`, `state.rs`, `util.rs` | `agent.rs`, `state.rs`, `threat.rs` |
| `service.rs` | `agent.rs` | - |
| `settings.rs` | `config.rs`, `util.rs` | `agent.rs`, `aiguard.rs`, `api.rs`, `downloads.rs`, `integrity.rs`, `netwatch.rs`, `portwatch.rs`, `registry.rs`, `regtree.rs`, `regwatch.rs`, `schedules.rs`, `software.rs` |
| `software.rs` | `intel_client.rs`, `settings.rs`, `state.rs`, `util.rs` | `state.rs` |
| `state.rs` | `config.rs`, `downloads.rs`, `filescan.rs`, `firewall.rs`, `integrity.rs`, `logs.rs`, `registry.rs`, `schedules.rs`, `software.rs`, `system.rs`, `util.rs` | `agent.rs`, `aiguard.rs`, `api.rs`, `appupdates.rs`, `collector.rs`, `downloads.rs`, `filescan.rs`, `firewall.rs`, `integrity.rs`, `netwatch.rs`, `portwatch.rs`, `registry.rs`, `regtree.rs`, `regwatch.rs`, `schedules.rs`, `software.rs`, `system.rs`, `threat.rs`, `watchers.rs` |
| `system.rs` | `state.rs`, `util.rs` | `state.rs` |
| `threat.rs` | `registry.rs`, `schedules.rs`, `state.rs`, `util.rs` | `api.rs` |
| `util.rs` | - | `aiguard.rs`, `alert.rs`, `api.rs`, `appupdates.rs`, `cli.rs`, `collector.rs`, `downloads.rs`, `events.rs`, `fileinfo.rs`, `filescan.rs`, `firewall.rs`, `integrity.rs`, `isolation.rs`, `logs.rs`, `netwatch.rs`, `portwatch.rs`, `registry.rs`, `regtree.rs`, `regwatch.rs`, `schedules.rs`, `settings.rs`, `software.rs`, `state.rs`, `system.rs`, `threat.rs`, `watchers.rs` |
| `watchers.rs` | `state.rs`, `util.rs` | - |

## 2. Python modules (`backend/scan`)

| File | Imports |
|---|---|
| `accounts.py` | `winaccount.py` |
| `admin.py` | - |
| `ai_api.py` | `accounts.py`, `ai_common.py`, `aimodel.py`, `cmdguard.py`, `deepnets.py`, `flowwatch.py`, `netshield.py`, `pemodel.py`, `sentinel.py`, `store.py` |
| `ai_benchmark.py` | - |
| `ai_common.py` | `aimodel.py`, `netshield.py`, `sentinel.py` |
| `aimodel.py` | - |
| `build.py` | `admin.py`, `ai_common.py`, `aimodel.py`, `deepnets.py`, `pemodel.py`, `train_ai.py`, `yara_engine.py` |
| `build_dataset.py` | `admin.py`, `pefeatures.py` |
| `cmdguard.py` | `aimodel.py`, `filescan.py` |
| `deep_data.py` | `deepnets.py` |
| `deepnets.py` | `ai_common.py`, `aimodel.py` |
| `deobf.py` | - |
| `domaincheck.py` | `intel.py` |
| `ensure_cuda.py` | `admin.py` |
| `fileid.py` | `hashdb.py`, `yara_engine.py` |
| `filescan.py` | `ai_common.py`, `aimodel.py`, `deepnets.py`, `deobf.py`, `fileid.py`, `hashdb.py`, `intel.py`, `pdfjs.py`, `pemodel.py`, `stegometa.py`, `yara_engine.py` |
| `flowwatch.py` | `ai_common.py`, `deepnets.py` |
| `gitsync.py` | `accounts.py`, `ai_common.py`, `aimodel.py`, `intel.py`, `yara_engine.py` |
| `gpu.py` | - |
| `hashdb.py` | `admin.py`, `yara_engine.py` |
| `intel.py` | `deepnets.py`, `hashdb.py`, `kev.py` |
| `kev.py` | `ai_common.py` |
| `make_init_weights.py` | `admin.py`, `deepnets.py` |
| `modeltrain.py` | `accounts.py`, `aimodel.py`, `train_ai.py` |
| `netshield.py` | `ai_common.py` |
| `pack_rules.py` | `admin.py`, `yara_engine.py` |
| `pdfjs.py` | - |
| `pefeatures.py` | - |
| `pemodel.py` | `pefeatures.py` |
| `reganalyze.py` | `aimodel.py`, `sentinel.py`, `store.py`, `yara_engine.py` |
| `run.py` | `admin.py`, `server.py` |
| `sentinel.py` | `ai_common.py` |
| `server.py` | `accounts.py`, `ai_api.py`, `domaincheck.py`, `filescan.py`, `gitsync.py`, `intel.py`, `modeltrain.py`, `reganalyze.py`, `store.py`, `yara_engine.py` |
| `stegometa.py` | - |
| `store.py` | `aimodel.py` |
| `train_ai.py` | `admin.py`, `ai_benchmark.py`, `aimodel.py` |
| `train_deep.py` | `admin.py`, `ai_common.py`, `deep_data.py`, `deepnets.py`, `gpu.py` |
| `train_netshield.py` | `admin.py`, `ai_common.py`, `netshield.py` |
| `train_pe.py` | `pefeatures.py`, `pemodel.py` |
| `train_sentinel.py` | `admin.py`, `ai_common.py`, `sentinel.py` |
| `winaccount.py` | `admin.py` |
| `yara_engine.py` | - |

## 3. JavaScript / JSX (`frontend/src`, `desktop`)

| File | Imports |
|---|---|
| `App.jsx` | `api.js`, `components/Feedback.jsx`, `components/Icon.jsx`, `components/Loader.jsx`, `components/Logo.jsx`, `pages/AIShield.jsx`, `pages/Dashboard.jsx`, `pages/Downloads.jsx`, `pages/Firewall.jsx`, `pages/Logs.jsx`, `pages/PortWatch.jsx`, `pages/Registry.jsx`, `pages/Scan.jsx`, `pages/Settings.jsx`, `pages/System.jsx`, `theme/theme.jsx` |
| `api.js` | - |
| `components/AIShieldCoverage.jsx` | `scan/scanApi.js` |
| `components/AreaChart.jsx` | - |
| `components/BlockIp.jsx` | `api.js`, `components/Button.jsx`, `components/Feedback.jsx` |
| `components/Button.jsx` | `components/Icon.jsx` |
| `components/CheckServices.jsx` | `components/Button.jsx`, `components/Feedback.jsx`, `components/Icon.jsx`, `components/NvdNotice.jsx`, `export.js`, `scan/scanApi.js` |
| `components/ContentReport.jsx` | `components/HiddenScripts.jsx` |
| `components/EventsPanel.jsx` | `api.js`, `components/Button.jsx`, `components/Icon.jsx`, `components/Loader.jsx`, `format.js` |
| `components/ExportBar.jsx` | `components/Button.jsx`, `components/Feedback.jsx`, `export.js` |
| `components/Feedback.jsx` | `components/Button.jsx` |
| `components/FolderPicker.jsx` | `api.js`, `components/Button.jsx` |
| `components/Gauge.jsx` | - |
| `components/HiddenScripts.jsx` | `components/Button.jsx`, `components/Feedback.jsx`, `export.js` |
| `components/Icon.jsx` | - |
| `components/KeysForm.jsx` | `components/Button.jsx`, `components/Feedback.jsx`, `components/Icon.jsx`, `scan/scanApi.js` |
| `components/LinkedThreat.jsx` | `api.js`, `components/Button.jsx`, `components/Feedback.jsx` |
| `components/Loader.jsx` | `components/Button.jsx`, `components/Logo.jsx` |
| `components/Logo.jsx` | - |
| `components/NvdNotice.jsx` | `components/Icon.jsx` |
| `components/SchedulesPanel.jsx` | `api.js`, `components/Button.jsx`, `components/Feedback.jsx`, `components/Loader.jsx`, `format.js` |
| `components/SoftwarePanel.jsx` | `api.js`, `components/ExportBar.jsx`, `components/Icon.jsx`, `components/Loader.jsx`, `components/NvdNotice.jsx`, `format.js` |
| `components/SourceGroups.jsx` | `api.js`, `components/Button.jsx`, `components/Feedback.jsx`, `components/Icon.jsx` |
| `components/StatusPill.jsx` | - |
| `components/TrafficWatch.jsx` | `api.js`, `components/BlockIp.jsx`, `components/ExportBar.jsx`, `components/Icon.jsx`, `components/Loader.jsx`, `format.js` |
| `components/registry/ChangesTable.jsx` | `format.js` |
| `components/registry/EntriesTable.jsx` | `api.js`, `components/Button.jsx`, `components/Feedback.jsx`, `components/registry/HowToFind.jsx`, `scan/scanApi.js` |
| `components/registry/GuardCard.jsx` | `api.js`, `components/Feedback.jsx` |
| `components/registry/HowToFind.jsx` | `api.js`, `components/Button.jsx`, `components/Feedback.jsx` |
| `components/registry/MapView.jsx` | `components/registry/HowToFind.jsx` |
| `components/registry/RestorePoints.jsx` | `api.js`, `components/Button.jsx`, `components/Feedback.jsx`, `format.js` |
| `components/registry/SetupForm.jsx` | `api.js`, `components/Button.jsx`, `components/Feedback.jsx` |
| `components/settings/Accounts.jsx` | `components/Button.jsx`, `components/Feedback.jsx`, `components/Icon.jsx`, `scan/ScanGate.jsx`, `scan/scanApi.js` |
| `components/settings/AppUpdates.jsx` | `api.js`, `components/Button.jsx`, `components/Feedback.jsx`, `components/Icon.jsx` |
| `components/settings/Folders.jsx` | `api.js`, `components/Button.jsx`, `components/Feedback.jsx`, `components/FolderPicker.jsx`, `components/Icon.jsx` |
| `components/settings/Integrity.jsx` | `api.js`, `components/Button.jsx`, `components/Feedback.jsx`, `components/FolderPicker.jsx`, `components/Icon.jsx`, `format.js` |
| `components/settings/ModelTraining.jsx` | `components/Button.jsx`, `components/Feedback.jsx`, `components/Icon.jsx`, `scan/ScanGate.jsx`, `scan/scanApi.js` |
| `components/settings/Services.jsx` | `api.js`, `components/Button.jsx`, `components/Feedback.jsx`, `components/Icon.jsx`, `components/Loader.jsx`, `format.js` |
| `components/settings/Updates.jsx` | `components/Button.jsx`, `components/Feedback.jsx`, `components/Icon.jsx`, `scan/ScanGate.jsx`, `scan/scanApi.js` |
| `export.js` | - |
| `format.js` | - |
| `main.jsx` | `App.jsx`, `scan/ScanGate.jsx`, `theme/theme.jsx` |
| `pages/AIShield.jsx` | `api.js`, `components/AIShieldCoverage.jsx`, `components/Button.jsx`, `components/Feedback.jsx`, `components/Loader.jsx`, `format.js` |
| `pages/Dashboard.jsx` | `api.js`, `components/AreaChart.jsx`, `components/BlockIp.jsx`, `components/Gauge.jsx`, `components/Icon.jsx`, `components/Loader.jsx`, `components/StatusPill.jsx`, `format.js` |
| `pages/Downloads.jsx` | `api.js`, `components/Button.jsx`, `components/CheckServices.jsx`, `components/ContentReport.jsx`, `components/ExportBar.jsx`, `components/Feedback.jsx`, `components/Icon.jsx`, `components/LinkedThreat.jsx`, `components/Loader.jsx`, `export.js`, `format.js`, `scan/scanApi.js` |
| `pages/Firewall.jsx` | `api.js`, `components/BlockIp.jsx`, `components/Button.jsx`, `components/Feedback.jsx`, `components/Icon.jsx`, `components/Loader.jsx`, `format.js` |
| `pages/Logs.jsx` | `api.js`, `components/Button.jsx`, `components/EventsPanel.jsx`, `components/Icon.jsx`, `components/Loader.jsx`, `components/SchedulesPanel.jsx`, `format.js` |
| `pages/PortWatch.jsx` | `api.js`, `components/Button.jsx`, `components/Feedback.jsx`, `components/Loader.jsx`, `components/TrafficWatch.jsx`, `format.js` |
| `pages/Registry.jsx` | `api.js`, `components/Button.jsx`, `components/Feedback.jsx`, `components/Loader.jsx`, `components/registry/ChangesTable.jsx`, `components/registry/EntriesTable.jsx`, `components/registry/GuardCard.jsx`, `components/registry/MapView.jsx`, `components/registry/RestorePoints.jsx`, `components/registry/SetupForm.jsx` |
| `pages/Scan.jsx` | `api.js`, `components/Button.jsx`, `components/ContentReport.jsx`, `components/ExportBar.jsx`, `components/Feedback.jsx`, `components/HiddenScripts.jsx`, `components/Icon.jsx`, `components/LinkedThreat.jsx`, `components/SoftwarePanel.jsx`, `components/SourceGroups.jsx`, `export.js`, `format.js` |
| `pages/Settings.jsx` | `api.js`, `components/Icon.jsx`, `components/KeysForm.jsx`, `components/Loader.jsx`, `components/NvdNotice.jsx`, `components/settings/Accounts.jsx`, `components/settings/AppUpdates.jsx`, `components/settings/Folders.jsx`, `components/settings/Integrity.jsx`, `components/settings/ModelTraining.jsx`, `components/settings/Services.jsx`, `components/settings/Updates.jsx`, `scan/scanApi.js`, `theme/theme.jsx` |
| `pages/System.jsx` | `api.js`, `components/Button.jsx`, `components/Feedback.jsx`, `components/Icon.jsx`, `components/Loader.jsx`, `format.js` |
| `scan/ScanGate.jsx` | `components/Button.jsx`, `components/Loader.jsx`, `scan/scanApi.js` |
| `scan/scanApi.js` | - |
| `theme/theme.jsx` | `components/Icon.jsx` |
| `vite.config.js` | - |
| `desktop/main.cjs` | `server.cjs` |
| `desktop/server.cjs` | - |

## 4. Rust agent routes (`api.rs`, port 7878) and who calls them

The dashboard calls these as `/api/...` through the proxy. Handlers live in `api.rs` and call the module named in section 1.

| Method | Route | Handler | Called from |
|---|---|---|---|
| GET | `/api` | `index` | Vite / Electron proxy and external clients |
| GET | `/api/index` | `index` | `pages/System.jsx` |
| GET | `/api/health` | `health` | Vite / Electron proxy and external clients |
| GET | `/api/status` | `status` | `App.jsx` |
| GET | `/api/system` | `system_info` | `App.jsx`, `pages/System.jsx` |
| GET | `/api/snapshot` | `snapshot` | `pages/System.jsx` |
| GET | `/api/metrics` | `metrics` | `pages/Dashboard.jsx`, `pages/Firewall.jsx` |
| GET | `/api/alerts` | `alerts` | `pages/Dashboard.jsx`, `pages/Firewall.jsx` |
| GET | `/api/logs` | `logs` | `App.jsx`, `pages/Logs.jsx` |
| GET | `/api/firewall` | `fw_list` | `App.jsx`, `components/BlockIp.jsx`, `pages/Dashboard.jsx`, `pages/Firewall.jsx` |
| POST | `/api/firewall/refresh` | `fw_refresh` | `pages/Firewall.jsx` |
| POST | `/api/firewall/rules` | `fw_add` | `pages/Firewall.jsx` |
| POST | `/api/firewall/rules/toggle` | `fw_toggle` | `pages/Firewall.jsx` |
| POST | `/api/firewall/rules/delete` | `fw_delete` | `pages/Firewall.jsx` |
| POST | `/api/firewall/block-ip` | `fw_block` | `components/BlockIp.jsx` |
| POST | `/api/firewall/logging` | `fw_logging` | `pages/Firewall.jsx` |
| POST | `/api/firewall/clear` | `fw_clear` | `pages/Firewall.jsx` |
| POST | `/api/firewall/port/stop` | `fw_port_stop` | `pages/Firewall.jsx` |
| POST | `/api/firewall/port/start` | `fw_port_start` | `pages/Firewall.jsx` |
| GET | `/api/events` | `events` | `components/EventsPanel.jsx` |
| GET | `/api/dns/resolve` | `dns_resolve` | `pages/Firewall.jsx` |
| GET | `/api/downloads` | `downloads_list` | `App.jsx`, `pages/Downloads.jsx`, `pages/Settings.jsx` |
| POST | `/api/downloads/decision` | `downloads_decide` | `pages/Downloads.jsx` |
| POST | `/api/downloads/remove` | `downloads_remove` | `pages/Downloads.jsx` |
| GET | `/api/filescan/browse` | `filescan_browse` | `components/FolderPicker.jsx`, `pages/Scan.jsx` |
| POST | `/api/filescan/start` | `filescan_start` | `pages/Scan.jsx` |
| GET | `/api/filescan/status` | `filescan_status` | `pages/Scan.jsx` |
| POST | `/api/filescan/cancel` | `filescan_cancel` | `pages/Scan.jsx` |
| POST | `/api/filescan/source` | `filescan_source` | `components/SourceGroups.jsx` |
| GET | `/api/filescan/monitor` | `filescan_monitor` | `pages/Scan.jsx` |
| GET | `/api/netwatch` | `netwatch_list` | `components/TrafficWatch.jsx` |
| GET | `/api/settings` | `settings_get` | `App.jsx`, `components/settings/Folders.jsx`, `pages/Settings.jsx` |
| POST | `/api/settings/watch-dirs` | `settings_dirs` | `components/settings/Folders.jsx` |
| GET | `/api/services` | `services_list` | `components/settings/Services.jsx` |
| POST | `/api/services/set` | `services_set` | `components/settings/Services.jsx` |
| GET | `/api/integrity` | `integrity_list` | `components/settings/Integrity.jsx`, `pages/Settings.jsx` |
| POST | `/api/integrity/add` | `integrity_add` | `components/settings/Integrity.jsx` |
| POST | `/api/integrity/remove` | `integrity_remove` | `components/settings/Integrity.jsx` |
| POST | `/api/integrity/accept` | `integrity_accept` | `components/settings/Integrity.jsx` |
| POST | `/api/integrity/check` | `integrity_check` | `components/settings/Integrity.jsx` |
| GET | `/api/apps/updates` | `apps_updates` | `components/settings/AppUpdates.jsx` |
| POST | `/api/apps/refresh` | `apps_refresh` | `components/settings/AppUpdates.jsx` |
| POST | `/api/apps/update` | `apps_update` | `components/settings/AppUpdates.jsx` |
| GET | `/api/software` | `software_list` | `components/SoftwarePanel.jsx`, `pages/Scan.jsx` |
| POST | `/api/software/rescan` | `software_rescan` | `pages/Scan.jsx` |
| POST | `/api/threat/links` | `threat_links` | `components/LinkedThreat.jsx` |
| POST | `/api/threat/remove` | `threat_remove` | `components/LinkedThreat.jsx` |
| GET | `/api/registry` | `registry_view` | `App.jsx`, `components/registry/GuardCard.jsx`, `components/registry/HowToFind.jsx`, `components/registry/RestorePoints.jsx`, `components/registry/SetupForm.jsx`, `pages/Registry.jsx` |
| POST | `/api/registry/setup` | `registry_setup` | `components/registry/SetupForm.jsx` |
| POST | `/api/registry/rescan` | `registry_rescan` | `pages/Registry.jsx` |
| POST | `/api/registry/delete` | `registry_delete` | - |
| POST | `/api/registry/reset` | `registry_reset` | - |
| POST | `/api/registry/trust` | `registry_trust` | - |
| POST | `/api/registry/isolated` | `registry_isolated` | `pages/Registry.jsx` |
| POST | `/api/registry/point` | `registry_point` | `pages/Registry.jsx` |
| POST | `/api/registry/windows-point` | `registry_windows_point` | `pages/Registry.jsx` |
| POST | `/api/registry/restore` | `registry_restore` | `components/registry/RestorePoints.jsx` |
| POST | `/api/registry/guard` | `registry_guard` | `components/registry/GuardCard.jsx` |
| POST | `/api/registry/open` | `registry_open` | `components/registry/HowToFind.jsx` |
| GET | `/api/portwatch` | `portwatch_view` | `pages/PortWatch.jsx` |
| POST | `/api/portwatch/ack` | `portwatch_ack` | `pages/PortWatch.jsx` |
| GET | `/api/aiguard` | `aiguard_view` | `pages/AIShield.jsx` |
| POST | `/api/aiguard/mode` | `aiguard_mode` | `pages/AIShield.jsx` |
| POST | `/api/aiguard/scan-style` | `aiguard_scan_style` | `pages/AIShield.jsx` |
| POST | `/api/aiguard/scan-now` | `aiguard_scan_now` | `pages/AIShield.jsx` |
| POST | `/api/aiguard/allow` | `aiguard_allow` | - |
| POST | `/api/aiguard/act` | `aiguard_act` | `pages/AIShield.jsx` |
| GET | `/api/schedules` | `schedules_view` | `components/SchedulesPanel.jsx` |
| POST | `/api/schedules/refresh` | `schedules_refresh` | `components/SchedulesPanel.jsx` |

## 5. Python service routes (port 8000) and who calls them

The dashboard reaches them as `/scan-api/...`; the Rust agent calls some directly on `127.0.0.1:8000` through `intel_client.rs`.

| Method | Route | File | Called from |
|---|---|---|---|
| POST | `/api/ai/benchmark` | `ai_api.py` | not used by the dashboard |
| GET | `/api/ai/command/recent` | `ai_api.py` | not used by the dashboard |
| POST | `/api/ai/command/scan` | `ai_api.py` | not used by the dashboard |
| POST | `/api/ai/deep/feedback` | `ai_api.py` | `scan/scanApi.js` |
| POST | `/api/ai/deep/reload` | `ai_api.py` | not used by the dashboard |
| GET | `/api/ai/deep/status` | `ai_api.py` | `components/AIShieldCoverage.jsx` |
| POST | `/api/ai/netshield` | `ai_api.py` | not used by the dashboard |
| POST | `/api/ai/reset` | `ai_api.py` | not used by the dashboard |
| POST | `/api/ai/sentinel` | `ai_api.py` | not used by the dashboard |
| GET | `/api/ai/status` | `ai_api.py` | not used by the dashboard |
| POST | `/api/enroll` | `server.py` | `scan/ScanGate.jsx` |
| GET | `/api/filescan/ai` | `filescan.py` | not used by the dashboard |
| POST | `/api/filescan/analyze` | `filescan.py` | `intel_client.rs` / `downloads.rs` / `software.rs` / `filescan.rs` (Rust agent) |
| GET | `/api/health` | `server.py` | `pages/Settings.jsx` |
| POST | `/api/intel/analyze` | `intel.py` | `intel_client.rs` / `downloads.rs` / `software.rs` / `filescan.rs` (Rust agent) |
| POST | `/api/intel/config` | `intel.py` | `components/KeysForm.jsx` |
| POST | `/api/intel/domain` | `domaincheck.py` | `components/CheckServices.jsx` |
| POST | `/api/intel/hash` | `intel.py` | `components/CheckServices.jsx` |
| GET | `/api/intel/hashes` | `intel.py` | not used by the dashboard |
| POST | `/api/intel/hashes/update` | `intel.py` | not used by the dashboard |
| POST | `/api/intel/software` | `intel.py` | `components/CheckServices.jsx`, `intel_client.rs` / `downloads.rs` / `software.rs` / `filescan.rs` (Rust agent) |
| GET | `/api/intel/status` | `intel.py` | `components/CheckServices.jsx`, `components/KeysForm.jsx`, `pages/Settings.jsx` |
| POST | `/api/login` | `server.py` | `scan/ScanGate.jsx` |
| GET | `/api/logs` | `server.py` | not used by the dashboard |
| POST | `/api/model/reset` | `modeltrain.py` | `components/settings/ModelTraining.jsx` |
| GET | `/api/model/status` | `modeltrain.py` | `components/settings/ModelTraining.jsx` |
| POST | `/api/model/train` | `modeltrain.py` | `components/settings/ModelTraining.jsx` |
| POST | `/api/registry/judge` | `reganalyze.py` | not used by the dashboard |
| GET | `/api/status` | `server.py` | `scan/ScanGate.jsx` |
| POST | `/api/store/action` | `store.py` | not used by the dashboard |
| GET | `/api/store/actions` | `store.py` | not used by the dashboard |
| POST | `/api/store/finding` | `store.py` | not used by the dashboard |
| GET | `/api/store/findings` | `store.py` | not used by the dashboard |
| POST | `/api/store/prune` | `store.py` | not used by the dashboard |
| GET | `/api/store/stats` | `store.py` | not used by the dashboard |
| POST | `/api/sync/frequency` | `gitsync.py` | `components/settings/Updates.jsx` |
| POST | `/api/sync/pull` | `gitsync.py` | `components/settings/Updates.jsx` |
| GET | `/api/sync/status` | `gitsync.py` | `components/settings/Updates.jsx` |
| GET | `/api/users` | `server.py` | `components/settings/Accounts.jsx`, `scan/ScanGate.jsx` |
| POST | `/api/users/add` | `server.py` | `components/settings/Accounts.jsx` |
| POST | `/api/users/delete` | `server.py` | `components/settings/Accounts.jsx` |
| POST | `/api/users/password` | `server.py` | `components/settings/Accounts.jsx` |
| POST | `/api/yara/reload` | `yara_engine.py` | not used by the dashboard |
| GET | `/api/yara/status` | `yara_engine.py` | not used by the dashboard |
