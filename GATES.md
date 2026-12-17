# Gates: KingsGuard endpoint protection, capture and detection

OWNS: .env.example, ARCHITECTURE.md, backend/alembic.ini, backend/migrations/env.py, backend/pyproject.toml, backend/requirements.lock.txt, backend/sentinel/api.py, backend/sentinel/adapters/windows.py, backend/sentinel/config.py, backend/sentinel/desktop_entry.py, backend/sentinel/desktop_runtime.py, backend/sentinel/detection.py, backend/sentinel/local_sensor.py, backend/sentinel/network_sensor.py, backend/sentinel/pktmon_capture.py, backend/sentinel/remote_gateway.py, backend/sentinel/rules.py, backend/sentinel/schemas.py, backend/sentinel/simulation.py, backend/sentinel/windows_sensor_service.py, backend/sentinel/windows_sensor.py, backend/sentinel/windows_defender.py, backend/sentinel/windows_firewall.py, backend/tests/test_desktop_runtime.py, backend/tests/test_detection_correlation.py, backend/tests/test_network_capture.py, backend/tests/test_platform.py, backend/tests/test_remote_sensor_gateway.py, backend/tests/test_windows_sensor_service.py, backend/tests/test_windows_sensor.py, backend/tests/test_windows_defender.py, backend/tests/test_windows_firewall.py, compose.remote-sensors.yaml, DEPLOYMENT.md, desktop/build-win.mjs, desktop/installer.nsh, desktop/main.cjs, desktop/package-lock.json, desktop/package.json, desktop/preload.cjs, desktop/tests/main.test.cjs, desktop/tests/defender_integration.test.cjs, DETECTION_RULES.md, frontend/e2e/operations.spec.ts, frontend/nginx.remote-sensor.conf, frontend/src/api.ts, frontend/src/main.tsx, frontend/src/styles.css, GATES.md, README.md, RESPONSE_POLICIES.md, ROADMAP.md, scripts/build_desktop_runtime.ps1, scripts/check_desktop_docs.mjs, scripts/check_network_capture_admin.ps1, scripts/check_remote_sensor_gateway.py, scripts/check_sensor_service_package.mjs, scripts/desktop.ps1, scripts/run_network_capture_admin.ps1, scripts/setup.ps1, scripts/windows_event_reader.ps1, scripts/smoke_desktop_runtime.mjs, scripts/smoke_sensor_service.mjs, SECURITY.md, THREAT_MODEL.md, WINDOWS_SENSOR.md

Scope: Release 0.3.10 adds cautious quick-scan lifecycle tracking by bounded Defender Operational scan IDs alongside the read-only activity view. Verification uses synthetic events and never launches a live scan or containment action.

- [x] G1: Local capture enrollment creates an authorized local asset and scoped sensor safely
  CHECK: node ..\scripts\run_gate.mjs LOCAL_CAPTURE_ENROLLMENT_API_OK ..\.venv\Scripts\python.exe -m pytest tests/test_network_capture.py -q -k local_capture_enrollment
  EXPECT: LOCAL_CAPTURE_ENROLLMENT_API_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=da5aa2295f2cb60acfcb8b438deeb9247c3c6f3946797390ff834f82e72456b5; exit=0; EXPECT=matched; output-sha256=da3d5a38150548a17368c544c4a2acf6b74ce481383e867a921e7ef532048b01; output-bytes=580; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=9b3309b5f6eb/39 entries

- [x] G2: The dashboard empty state can enroll the local PC and then start the mocked capture flow
  CHECK: node ..\scripts\run_gate.mjs LOCAL_CAPTURE_ENROLLMENT_E2E_OK npm.cmd run test:e2e -- --grep empty.sensor.state
  EXPECT: LOCAL_CAPTURE_ENROLLMENT_E2E_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=c8699f2787c0125ff895afdc60e0ae1fd7ff85541c8db7f2f17103819a444c51; exit=0; EXPECT=matched; output-sha256=3968b7936638367237f4b4623c6490ff5806e3661b9c1a88bd88e294ab0b7467; output-bytes=1631; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=9b3309b5f6eb/39 entries

- [x] G3: Backend regression suite passes after adding enrollment
  CHECK: node ..\scripts\run_gate.mjs LOCAL_CAPTURE_BACKEND_REGRESSION_OK ..\.venv\Scripts\python.exe -m pytest -q
  EXPECT: LOCAL_CAPTURE_BACKEND_REGRESSION_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=e7d12ec917a256cbd231c7adf218ae104515854fb1d7695dfb437acb52f5c2ba; exit=0; EXPECT=matched; output-sha256=e38a86cd227b948c88186b883e430d0ce8300b8cf0d090ec9949d15ee343fd33; output-bytes=584; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=9b3309b5f6eb/39 entries

- [x] G4: Frontend type check and production bundle pass after the UX change
  CHECK: node ..\scripts\run_gate.mjs LOCAL_CAPTURE_FRONTEND_BUILD_OK npm.cmd run build
  EXPECT: LOCAL_CAPTURE_FRONTEND_BUILD_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=328ca9c038dc37facb0c1d698b66d42f4d6ab43df16f74566921c9df94f06dea; exit=0; EXPECT=matched; output-sha256=2fdd740127d0e118fd3bf8e368939c386d13c35ff7df9f1184b6458d40f90bd9; output-bytes=706; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=9b3309b5f6eb/39 entries

- [x] G5: Existing dashboard browser workflows remain functional
  CHECK: node ..\scripts\run_gate.mjs LOCAL_CAPTURE_FULL_E2E_OK npm.cmd run test:e2e
  EXPECT: LOCAL_CAPTURE_FULL_E2E_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=22c4a95fd990f64c82b4efa16ba9a59a8e5f57a9fc2afc61867be9562ea9e37b; exit=0; EXPECT=matched; output-sha256=a4034467e6ffba7a4366c635f45b480df50a4daeb0e2703b1ab500a0e415ffa2; output-bytes=2092; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=9b3309b5f6eb/39 entries

- [x] G6: Packet Monitor accepts zero offsets and the observed 40-byte metadata layout
  CHECK: node ..\scripts\run_gate.mjs PKTMON_ZERO_METADATA_OFFSET_OK ..\.venv\Scripts\python.exe -m pytest tests/test_network_capture.py -q -k pktmon_callback
  EXPECT: PKTMON_ZERO_METADATA_OFFSET_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=481b71311fc3aefad0aded39ca3e584e47f48d76182197a470d6411e8d036a98; exit=0; EXPECT=matched; output-sha256=234951f6e6d7660e6a696e97bb4d55e607cbe2c30f318a2a471bbd63328f221a; output-bytes=579; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=9b3309b5f6eb/39 entries

- [x] G7: Python source and tests pass Ruff lint
  CHECK: node ..\scripts\run_gate.mjs LOCAL_CAPTURE_RUFF_OK ..\.venv\Scripts\ruff.exe check sentinel tests migrations
  EXPECT: LOCAL_CAPTURE_RUFF_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=799ff241e89cc0fd728fb80bc0c4050c7c8d0ffae3276feee5b541b3cab6ea21; exit=0; EXPECT=matched; output-sha256=244639f9105c8997c914f92dfce96ade55ee2fb4b85cae424b7408a11bbb59a2; output-bytes=41; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=9b3309b5f6eb/39 entries

- [x] G8: Python source and tests pass Ruff formatting checks
  CHECK: node ..\scripts\run_gate.mjs LOCAL_CAPTURE_RUFF_FORMAT_OK ..\.venv\Scripts\ruff.exe format --check sentinel tests migrations
  EXPECT: LOCAL_CAPTURE_RUFF_FORMAT_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=c06147d4a973b03f6e5b33a53d1790350cb887b7f7fbbf3634714ba26b30438f; exit=0; EXPECT=matched; output-sha256=5a33a7772206089db73c11631dc932cc5585ce831831bfab77b348da6bfc0f6e; output-bytes=56; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=9b3309b5f6eb/39 entries

Recovery note: The previous root ledger reported 39/39 gates met on 2026-11-23. Its full definitions were overwritten during a documentation edit and were not present in the available workspace checkpoints. This file restores the latest intact local-capture checkpoint and records fresh gates for the current change; prior 39/39 output remains in the conversation history.


- [x] G9: The full dashboard suite validates current and legacy capture diagnostics
  CHECK: node ..\scripts\run_gate.mjs CAPTURE_DASHBOARD_E2E_OK npm.cmd run test:e2e
  EXPECT: CAPTURE_DASHBOARD_E2E_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=e61b0b6c5f6d9cdfff82cab5d75dbe7f4141d53d70783811307e1f0955a78aa3; exit=0; EXPECT=matched; output-sha256=18a990aae5a7edc1c47941a446765f6ad81b2ae0babf191857573fe0b9ada222; output-bytes=2090; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=7f5e026c3cb1/39 entries

- [x] G10: The frontend production bundle builds with legacy-safe diagnostics
  CHECK: node ..\scripts\run_gate.mjs CAPTURE_DASHBOARD_BUILD_OK npm.cmd run build
  EXPECT: CAPTURE_DASHBOARD_BUILD_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=97a1af718e8ef3207fe0415909990feb46eba52b3d0a0cd7cf13ed0ad73d06cc; exit=0; EXPECT=matched; output-sha256=0dce9206516b1bae06a85292de378084dd871624515639e41ba66ee199b3bda8; output-bytes=701; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=7f5e026c3cb1/39 entries

- [x] G11: The backend regression suite remains green
  CHECK: node ..\scripts\run_gate.mjs CAPTURE_BACKEND_OK ..\.venv\Scripts\python.exe -m pytest -q
  EXPECT: CAPTURE_BACKEND_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=01780d70fa9042345f9db6b94f9e725b3d9759d6b614d49399a70e43fff37bd8; exit=0; EXPECT=matched; output-sha256=e8879f1e199e54dce72e092c106c1c22326f496b479dfc4bd589fcbe94cdb102; output-bytes=648; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G12: The elevated API launcher parses and confirms restarts before interrupting capture
  CHECK: powershell.exe -NoProfile -File scripts/check_network_capture_admin.ps1
  EXPECT: NETWORK_RESTART_FLOW_OK
  CWD: .
  EVIDENCE: automatic-evidence=v1; definition-sha256=a68ddec54fe03d2712d5f1771428cf6a5c47edb896f770e1d84fa238b8fa3ce5; exit=0; EXPECT=matched; output-sha256=1b96667bdfde268dd9d7fa29349eb992dc3a2628787ca6bf738746ee5476b4eb; output-bytes=25; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL; path=7f5e026c3cb1/39 entries

- [x] G13: Backend capture diagnostics and event-delivery accounting pass regression tests
  CHECK: node ..\scripts\run_gate.mjs CAPTURE_PIPELINE_BACKEND_OK ..\.venv\Scripts\python.exe -m pytest -q
  EXPECT: CAPTURE_PIPELINE_BACKEND_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=cceb3bada398ea3f6f7776895543cf29644478f72358732e056ec5f44ed0681f; exit=0; EXPECT=matched; output-sha256=a7333ab96ef945b48ec895698f4b991dc8e44f64e5170aa93a665bf869af5010; output-bytes=657; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G14: Dashboard browser workflows cover current and legacy capture diagnostics
  CHECK: node ..\scripts\run_gate.mjs CAPTURE_PIPELINE_E2E_OK npm.cmd run test:e2e
  EXPECT: CAPTURE_PIPELINE_E2E_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=5abe757e2fedf581e259fda775f51402bdd364198e5a6438667da60a300d624e; exit=0; EXPECT=matched; output-sha256=b6f42b521c0e23d9c723f6752d879d1c1a59898a8139029a6e81d091336d0d2e; output-bytes=2089; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=7f5e026c3cb1/39 entries

- [x] G15: The frontend production bundle builds with pipeline diagnostics
  CHECK: node ..\scripts\run_gate.mjs CAPTURE_PIPELINE_BUILD_OK npm.cmd run build
  EXPECT: CAPTURE_PIPELINE_BUILD_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=e71ccaf55df7a51e9a670e5468281a09e3232782c6e8083f5937c3664e376a66; exit=0; EXPECT=matched; output-sha256=132cdfda4a1f033edd1340f4a10d9dafb2391399d94ffac53fb41740f9f6a1d0; output-bytes=699; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=7f5e026c3cb1/39 entries

- [x] G16: Changed backend files pass Ruff lint
  CHECK: node ..\scripts\run_gate.mjs CAPTURE_PIPELINE_RUFF_OK ..\.venv\Scripts\ruff.exe check sentinel\network_sensor.py sentinel\pktmon_capture.py sentinel\network_capture.py tests\test_network_capture.py
  EXPECT: CAPTURE_PIPELINE_RUFF_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=232df95d56c62831ef305bb5358fb67b3e8992445115cbcf52e79496a6198e5a; exit=0; EXPECT=matched; output-sha256=cd6907ebcdc94c5b0352d283327ddac4d3717f5b14828beedf77325f4a74cb53; output-bytes=44; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G17: Changed backend files pass Ruff formatting checks
  CHECK: node ..\scripts\run_gate.mjs CAPTURE_PIPELINE_FORMAT_OK ..\.venv\Scripts\ruff.exe format --check sentinel\network_sensor.py sentinel\pktmon_capture.py sentinel\network_capture.py tests\test_network_capture.py
  EXPECT: CAPTURE_PIPELINE_FORMAT_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=b207ed231d66ca2e1aa8f032c557e0dd911ecf162d9f6ef0e6dd674245cc1848; exit=0; EXPECT=matched; output-sha256=dfbcb5176ad95aca9a3d36f9254b79392c7bf9c7658626c3a5668885749da75e; output-bytes=53; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G18: Graceful capture stop drains queued frames before final loss accounting
  CHECK: node ..\scripts\run_gate.mjs CAPTURE_STOP_DRAIN_OK ..\.venv\Scripts\python.exe -m pytest tests\test_network_capture.py -q -k "processes_reader_queue_after_capture_stops or pktmon_stop_can_preserve_reader_queue or inflight_frames_during_graceful_stop"
  EXPECT: CAPTURE_STOP_DRAIN_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=c2d1bc8ed4f532a65849d9dfc49c9cca78bfe4eacb74625197cb74b7f93308b7; exit=0; EXPECT=matched; output-sha256=33d8ef738537776a576b69b9ac746b94f1405705cb6c6fed4f3a09767654457a; output-bytes=570; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G19: UDP discovery and ICMP host sweeps correlate to recon alerts; benign controls remain clean
  CHECK: node ..\scripts\run_gate.mjs NETWORK_RECON_MULTI_PROTOCOL_OK ..\.venv\Scripts\python.exe -m pytest tests\test_detection_correlation.py tests\test_platform.py -q -k "recon_burst or every_synthetic_scenario"
  EXPECT: NETWORK_RECON_MULTI_PROTOCOL_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=d248030147d5c98c56b5bf8ffc9cda365e95d419f0387b7a37369bc904b3a941; exit=0; EXPECT=matched; output-sha256=1f3fc4b5a03b5301bc57b3721d31dd3df2d2e71221fce866e95870e039078d9e; output-bytes=580; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G20: The GUI simulation workflow presents UDP discovery and detects recon in the browser
  CHECK: node ..\scripts\run_gate.mjs NETWORK_RECON_GUI_OK npm.cmd run test:e2e
  EXPECT: NETWORK_RECON_GUI_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=4d5ff32968ca82a6784818875981a67690ab466bd346cfa18417e220f3147ef4; exit=0; EXPECT=matched; output-sha256=4a5754325de6c74632669496d455464551a1f98ee7b27421870d3498e76682da; output-bytes=2088; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=7f5e026c3cb1/39 entries

- [x] G21: Complete backend regression suite passes after protocol expansion
  CHECK: node ..\scripts\run_gate.mjs NETWORK_RECON_BACKEND_OK ..\.venv\Scripts\python.exe -m pytest -q
  EXPECT: NETWORK_RECON_BACKEND_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=a57ca1649e602694f862cdf2c32910bf8c8a7fd3e4f78cf092caf3f39c327d92; exit=0; EXPECT=matched; output-sha256=7d7e32890882a1cc04c181026818661b5536cb96970f8cee00c1ccb9292ab53e; output-bytes=654; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G22: Changed detection and simulation modules pass Ruff lint
  CHECK: node ..\scripts\run_gate.mjs NETWORK_RECON_RUFF_OK ..\.venv\Scripts\ruff.exe check sentinel\detection.py sentinel\rules.py sentinel\simulation.py tests\test_detection_correlation.py tests\test_network_capture.py
  EXPECT: NETWORK_RECON_RUFF_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=54587b54babafb5fe16e4d60edf46cb1e27b9513ee2671b48b2f196203247920; exit=0; EXPECT=matched; output-sha256=c2781ab44e06a539229577ed1f97dee48e8c68a3ec86efae3280048da40da1e8; output-bytes=41; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G23: Changed detection and simulation modules pass Ruff formatting
  CHECK: node ..\scripts\run_gate.mjs NETWORK_RECON_FORMAT_OK ..\.venv\Scripts\ruff.exe format --check sentinel\detection.py sentinel\rules.py sentinel\simulation.py tests\test_detection_correlation.py tests\test_network_capture.py
  EXPECT: NETWORK_RECON_FORMAT_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=70f333c05137457a39db8525a75373e8db83637579f7b33e3630871b84174852; exit=0; EXPECT=matched; output-sha256=65bb87a39c5161062f95c485ddbbf3527675b74048e1ddcc6c130d00785fcae0; output-bytes=50; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G24: The production frontend bundle builds after the simulation workflow update
  CHECK: node ..\scripts\run_gate.mjs NETWORK_RECON_BUILD_OK npm.cmd run build
  EXPECT: NETWORK_RECON_BUILD_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=33d42b7878f388f01a69e378582a89cd83ea7b9b76d4c27abdf079b667d9941f; exit=0; EXPECT=matched; output-sha256=7424c10ca874480c14e30d9c1bad35e48a9f4ffa6d8f0b34f702897c1a528be9; output-bytes=697; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=7f5e026c3cb1/39 entries

- [x] G25: Multi-stage behavior detection meets the synthetic contract and preserves approved-alert visibility
  CHECK: node ..\scripts\run_gate.mjs COMPOSITE_BEHAVIOR_SCENARIOS_OK ..\.venv\Scripts\python.exe -m pytest tests\test_platform.py -q -k "every_synthetic_scenario or approved_multistage"
  EXPECT: COMPOSITE_BEHAVIOR_SCENARIOS_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=7e3d7aa9fbe29212aebb505aa3452482d4e7de65f4279d9979c26c0aa9de2049; exit=0; EXPECT=matched; output-sha256=6ff7222359423f53ce5f43ba70e71b64048d9e7368163fa519a025ed2149b06f; output-bytes=580; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G26: The dashboard simulation workflow displays the composite behavior result
  CHECK: node ..\scripts\run_gate.mjs COMPOSITE_BEHAVIOR_GUI_OK npm.cmd run test:e2e
  EXPECT: COMPOSITE_BEHAVIOR_GUI_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=400a2fb27e13972706a6d883993185359afceb1738c998f4d5e366a92751f19d; exit=0; EXPECT=matched; output-sha256=c687c047339899efc461d1fcb989b096e75634242da7d0ca97998cd94d4820ec; output-bytes=2093; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=7f5e026c3cb1/39 entries

- [x] G27: Complete backend regression suite passes after composite detection
  CHECK: node ..\scripts\run_gate.mjs COMPOSITE_BEHAVIOR_BACKEND_OK ..\.venv\Scripts\python.exe -m pytest -q
  EXPECT: COMPOSITE_BEHAVIOR_BACKEND_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=7840f10ffc59b5ff07f55cd920e3ac89ef2e0b7f41683478bf69d60f256127df; exit=0; EXPECT=matched; output-sha256=f38cbb6f07abe001e5422737a82732f981f76032f426c60989c81c4ebbe523e1; output-bytes=659; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G28: Changed composite detection files pass Ruff lint
  CHECK: node ..\scripts\run_gate.mjs COMPOSITE_BEHAVIOR_RUFF_OK ..\.venv\Scripts\ruff.exe check sentinel\detection.py sentinel\rules.py sentinel\simulation.py tests\test_platform.py
  EXPECT: COMPOSITE_BEHAVIOR_RUFF_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=29ce6571cd83713befcede5646e664a4bfeba0c31d0434bd9e249c879947ef8a; exit=0; EXPECT=matched; output-sha256=f813461cdf8d4a2fc5106416d9a7a0b22865517242cd844cababaa87dd01d7f6; output-bytes=46; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G29: Changed composite detection files pass Ruff formatting
  CHECK: node ..\scripts\run_gate.mjs COMPOSITE_BEHAVIOR_FORMAT_OK ..\.venv\Scripts\ruff.exe format --check sentinel\detection.py sentinel\rules.py sentinel\simulation.py tests\test_platform.py
  EXPECT: COMPOSITE_BEHAVIOR_FORMAT_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=890ac2ead2da2cfb42ab083e4199a62b355698ccaa1f1ba73de04c409ff08f4c; exit=0; EXPECT=matched; output-sha256=4ce010bdf2597ab88ebba498f6742623cb4840a4babb929d437d7d89599ffce5; output-bytes=55; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G30: Production frontend bundle builds after the composite alert workflow update
  CHECK: node ..\scripts\run_gate.mjs COMPOSITE_BEHAVIOR_BUILD_OK npm.cmd run build
  EXPECT: COMPOSITE_BEHAVIOR_BUILD_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=770f0af6948244bb786ae7a27ff4f85b2a00174d282f95b3cfcef320ede5763b; exit=0; EXPECT=matched; output-sha256=a5aa2b9fb87ab2672b16347991f88ec2271f5507d43f83d9ab8c3c40e6dc7745; output-bytes=702; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=7f5e026c3cb1/39 entries

- [x] G31: A final Packet Monitor callback during deactivation is preserved for graceful drain
  CHECK: node ..\scripts\run_gate.mjs CAPTURE_STOP_FINAL_CALLBACK_OK ..\.venv\Scripts\python.exe -m pytest tests\test_network_capture.py -q -k pktmon_stop_processes_callback_delivered_during_deactivation
  EXPECT: CAPTURE_STOP_FINAL_CALLBACK_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=8a1891c60267c08971e2fa263dd27f598ad628ad256d495904a8400e00527e7c; exit=0; EXPECT=matched; output-sha256=665b55d4f851dad10ef2b8afb372616002fb4fad158bb2d0af919fef4215546c; output-bytes=579; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G32: Account movement across source IP changes detects with evidence and benign controls stay negative
  CHECK: node ..\scripts\run_gate.mjs ACCOUNT_HOP_DETECTION_OK ..\.venv\Scripts\python.exe -m pytest tests\test_detection_correlation.py tests\test_platform.py -q -k "account_lateral_movement or every_synthetic_scenario"
  EXPECT: ACCOUNT_HOP_DETECTION_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=fbf2b8056594266e27e04ce3924122bf809ee9d1bad7dd104f9ab48bf118a60e; exit=0; EXPECT=matched; output-sha256=31ee2b531cc4219c383876cc1aa316c7eec5b4e534abea42b7d103319f9581d3; output-bytes=573; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G33: Browser simulation workflow exposes the account-hop scenario and alert
  CHECK: node ..\scripts\run_gate.mjs ACCOUNT_HOP_GUI_OK npm.cmd run test:e2e
  EXPECT: ACCOUNT_HOP_GUI_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=3c6b6d99767c19d11fb263695b7340dcab81e61547c4f6e8a62c8b75f5e27aee; exit=0; EXPECT=matched; output-sha256=9d7921506d2359c595807380e86ca8551807501babb22a597180acb4c1ab181a; output-bytes=2085; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=7f5e026c3cb1/39 entries

- [x] G34: Full backend regression suite passes with account correlation
  CHECK: node ..\scripts\run_gate.mjs ACCOUNT_HOP_BACKEND_OK ..\.venv\Scripts\python.exe -m pytest -q
  EXPECT: ACCOUNT_HOP_BACKEND_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=1611b1e2659ad0c0cde25eb0d833dfeb06528123b1ba486481be8e3b4183cce1; exit=0; EXPECT=matched; output-sha256=bbbd2fcfee1c8586024fefaae01cf03ff6256a95feeaa42ffae7f39f146f28c7; output-bytes=652; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G35: Changed Python modules and tests pass Ruff lint
  CHECK: node ..\scripts\run_gate.mjs ACCOUNT_HOP_RUFF_OK ..\.venv\Scripts\ruff.exe check sentinel\detection.py sentinel\rules.py sentinel\simulation.py tests\test_detection_correlation.py tests\test_platform.py
  EXPECT: ACCOUNT_HOP_RUFF_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=816fe409aff979633e94a5089dd42354ae69c84472a191a24d4aa155356f561e; exit=0; EXPECT=matched; output-sha256=afc0d3ee6a9f22e094964649c147db7467210544e4d7c1686d5378e245f0f281; output-bytes=39; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G36: Changed Python modules and tests pass Ruff formatting checks
  CHECK: node ..\scripts\run_gate.mjs ACCOUNT_HOP_FORMAT_OK ..\.venv\Scripts\ruff.exe format --check sentinel\detection.py sentinel\rules.py sentinel\simulation.py tests\test_detection_correlation.py tests\test_platform.py
  EXPECT: ACCOUNT_HOP_FORMAT_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=47cf31247f8449bdb18131d1dda5541763a3899c4daf39bdc46a7c3a2210e38d; exit=0; EXPECT=matched; output-sha256=b2446c36f96453a3f7a188ed357f6f8086997dc254737fecd4c184f47506ae0f; output-bytes=48; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G37: Production frontend bundle builds with the new simulation workflow
  CHECK: node ..\scripts\run_gate.mjs ACCOUNT_HOP_BUILD_OK npm.cmd run build
  EXPECT: ACCOUNT_HOP_BUILD_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=40baefe2cce531f600ce1f24a0642ff63fd61caa5b95b10a44803a8950608a63; exit=0; EXPECT=matched; output-sha256=fae6994554beb4c4b0a15859fe3d28541cd4dd98ae4ddff452769d224d1396b0; output-bytes=695; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=7f5e026c3cb1/39 entries

- [x] G38: Remote Windows sensor CA bundles add trust without disabling hostname verification
  CHECK: node ..\scripts\run_gate.mjs REMOTE_SENSOR_CA_TLS_OK ..\.venv\Scripts\python.exe -m pytest tests\test_windows_sensor.py -q -k remote_sensor_can_add_private_ca
  EXPECT: REMOTE_SENSOR_CA_TLS_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=d8cc2536f605b37459d58a16eedc0852d0af62cd836f9a993baddd48551e6852; exit=0; EXPECT=matched; output-sha256=080ac9caf783a22aff11f6ab643fdd15b2f49c5a9aaa84dc86a305015ad76a1d; output-bytes=572; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G39: HTTPS gateway config is TLS-only and keeps application services internal
  CHECK: node ..\scripts\run_gate.mjs REMOTE_SENSOR_GATEWAY_CONFIG_OK ..\.venv\Scripts\python.exe -m pytest tests\test_remote_sensor_gateway.py -q
  EXPECT: REMOTE_SENSOR_GATEWAY_CONFIG_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=1ed49069c77df35a56c2b5b7f18b2305cc4cc3b014d0463d0790fa711b75229c; exit=0; EXPECT=matched; output-sha256=12a00972704763f25959a5455ec4b427ae3d144a25ae76a9212a3b6797fc8d40; output-bytes=580; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G40: Gateway preflight rejects public binds, invalid origins and mismatched or expired certificates
  CHECK: node ..\scripts\run_gate.mjs REMOTE_SENSOR_GATEWAY_PREFLIGHT_OK ..\.venv\Scripts\python.exe -m pytest tests\test_remote_sensor_gateway.py -q -k preflight
  EXPECT: REMOTE_SENSOR_GATEWAY_PREFLIGHT_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=07ab09c5ce46aabe2bb0e3cb812df0090e26560cabf28f5233f5fe3f6742c9fc; exit=0; EXPECT=matched; output-sha256=ae459d80240a311779f8115e0c791694dc277e98b147e3241ccd5cdce87f87a0; output-bytes=583; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G41: Full backend suite passes with the optional sensor gateway
  CHECK: node ..\scripts\run_gate.mjs REMOTE_SENSOR_BACKEND_OK ..\.venv\Scripts\python.exe -m pytest -q
  EXPECT: REMOTE_SENSOR_BACKEND_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=43931e372bad6a8ae6efdb2c4aadfc57b7f0e2213350ab2684b4cfc04d6f0db2; exit=0; EXPECT=matched; output-sha256=f346f32df791bcfdabc43fc192f86f9d31cf9f0995b8d1f1b2388975d22e50f4; output-bytes=654; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G42: Changed Python modules and tests pass Ruff lint
  CHECK: node ..\scripts\run_gate.mjs REMOTE_SENSOR_RUFF_OK ..\.venv\Scripts\ruff.exe check sentinel\config.py sentinel\windows_sensor.py sentinel\remote_gateway.py tests\test_windows_sensor.py tests\test_remote_sensor_gateway.py ..\scripts\check_remote_sensor_gateway.py
  EXPECT: REMOTE_SENSOR_RUFF_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=d88192cde318e32e83bde8457d6c6e8d5974a3df4204986f696493cbdef9c93e; exit=0; EXPECT=matched; output-sha256=9eee23ad4e4cfbcf86b55f8207b90041c7da1e2e26fecfe95c88655f72fd4cd7; output-bytes=41; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G43: Changed Python modules and tests pass Ruff formatting
  CHECK: node ..\scripts\run_gate.mjs REMOTE_SENSOR_FORMAT_OK ..\.venv\Scripts\ruff.exe format --check sentinel\config.py sentinel\windows_sensor.py sentinel\remote_gateway.py tests\test_windows_sensor.py tests\test_remote_sensor_gateway.py ..\scripts\check_remote_sensor_gateway.py
  EXPECT: REMOTE_SENSOR_FORMAT_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=be1540cb2501870e4a782de1f3fe9754bf42534544d21bca0a1816e60f3a3821; exit=0; EXPECT=matched; output-sha256=46f5f72a365c3d3c9f464240a20bf528ef615de90d86e52c9b3987d01ad1c511; output-bytes=50; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G44: Desktop first-run setup creates one administrator only for the local desktop runtime
  CHECK: node ..\scripts\run_gate.mjs KG_DESKTOP_SETUP_OK ..\.venv\Scripts\python.exe -m pytest tests\test_desktop_runtime.py -q -k first_run_admin
  EXPECT: KG_DESKTOP_SETUP_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=75ac085b9144c1a104296c6cc16d368cf28b20079a7f6bd5526a056f57f651cb; exit=0; EXPECT=matched; output-sha256=ac4d3e861e312e9b654a4df7371e1575d6bcc930f92cd0027c783e79e7bfab40; output-bytes=568; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G45: Desktop runtime serves the built console from the same loopback origin as its API
  CHECK: node ..\scripts\run_gate.mjs KG_DESKTOP_SAME_ORIGIN_OK ..\.venv\Scripts\python.exe -m pytest tests\test_desktop_runtime.py -q -k desktop_static_console
  EXPECT: KG_DESKTOP_SAME_ORIGIN_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=7c8cd6188b9fb6ff98ad66640afbae4813348aa68359c85f21099d6369bc6dcc; exit=0; EXPECT=matched; output-sha256=b6e82a7352e4ea95553f1118b1a62d63e83efbf3408a279e1e8b57f26a585a0a; output-bytes=574; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G46: Desktop runtime initializes its local database and stops the event worker cleanly
  CHECK: node ..\scripts\run_gate.mjs KG_DESKTOP_RUNTIME_OK ..\.venv\Scripts\python.exe -m pytest tests\test_desktop_runtime.py -q
  EXPECT: KG_DESKTOP_RUNTIME_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=df4f1246afa2e673e2245670d80c1da2d1eb9d74f4abf9664727eff0e470b991; exit=0; EXPECT=matched; output-sha256=a922d536a607d1c09b1adadee4bf23138b12426e4aed3ad8ac607ae0338c2862; output-bytes=570; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G47: Electron renderer is sandboxed and cannot navigate to untrusted origins
  CHECK: node ..\scripts\run_gate.mjs KG_DESKTOP_SECURITY_OK npm.cmd test
  EXPECT: KG_DESKTOP_SECURITY_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=b7c2f961eeb08f486a69a8229580eaea411b8df4dba0f849ddd82a9017536f2a; exit=0; EXPECT=matched; output-sha256=b104afff2beb44efef70db1a199f705dd9c6a3488a0699ee93ddbf04ce5f33b9; output-bytes=576; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=7f5e026c3cb1/39 entries

- [x] G48: Windows desktop package bundles a runnable backend and produces a per-machine installer
  CHECK: node ..\scripts\run_gate.mjs KG_DESKTOP_INSTALLER_OK npm.cmd run build:win
  EXPECT: KG_DESKTOP_INSTALLER_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=3173d6779106e2d9f1a1ccbba278faa817d71190e07c7fd97f27dc8aa03d7ea5; exit=0; EXPECT=matched; output-sha256=794b0afee3babfa3ef37d90aa142e5822ff427cc0cddf362bc0897d503bfc5dd; output-bytes=22148; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=7f5e026c3cb1/39 entries

- [x] G49: Backend tests pass after adding the desktop runtime
  CHECK: node ..\scripts\run_gate.mjs KG_DESKTOP_REGRESSION_OK ..\.venv\Scripts\python.exe -m pytest -q
  EXPECT: KG_DESKTOP_REGRESSION_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=85947930dd38f880f2921e9061027d95e809c679a297bcaec91723953e0c8c53; exit=0; EXPECT=matched; output-sha256=f8f7ef07f5ac1568b1144cdb3d854712476fb4fb8e90a55d2392fba20e8cdc6d; output-bytes=654; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G50: Documentation matches desktop release 0.3.6 and describes bounded crash recovery
  CHECK: node ..\scripts\run_gate.mjs KG_DESKTOP_DOCS_036_OK node ..\scripts\check_desktop_docs.mjs
  EXPECT: KG_DESKTOP_DOCS_036_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=35fbefa0ba5829a556acc1c2dc69c50125c3df2af7b9588d4de0091bf9a1ab69; exit=0; EXPECT=matched; output-sha256=50203851982f95889b340d61acc292692ea2b1a66af8e5a6508e1260e364b2bb; output-bytes=42; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=7f5e026c3cb1/39 entries

- [x] G51: Frontend production build passes after desktop integration
  CHECK: node ..\scripts\run_gate.mjs KG_DESKTOP_FRONTEND_BUILD_OK npm.cmd run build
  EXPECT: KG_DESKTOP_FRONTEND_BUILD_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=3d88c226cc101a41146aaf338eac09c55420767037b2f7a6cce441ebc924945b; exit=0; EXPECT=matched; output-sha256=6579e5795e70f0c7c2b448548c602d0ffdc278c227bad9c3cf2aac2e6e6e447c; output-bytes=703; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=7f5e026c3cb1/39 entries

- [x] G52: Frontend browser workflows pass after desktop integration
  CHECK: node ..\scripts\run_gate.mjs KG_DESKTOP_FRONTEND_E2E_OK npm.cmd run test:e2e
  EXPECT: KG_DESKTOP_FRONTEND_E2E_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=833646f91fc7c51a5960391bc0449fae567fef422b5a400ba37a6498a82c07a8; exit=0; EXPECT=matched; output-sha256=bd1328bd5440e14be84998be7000713105874b4143f5e4e3506183930cd993ee; output-bytes=2094; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=7f5e026c3cb1/39 entries

- [x] G53: Packaged runtime serves the console and shuts down cleanly
  CHECK: node ..\scripts\smoke_desktop_runtime.mjs ..\backend\dist\KingsGuardRuntime\KingsGuardRuntime.exe ..\frontend\dist
  EXPECT: KG_DESKTOP_RUNTIME_SMOKE_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=6abe5afde75f6375fc98edd736c9166f7116545b54521e541d1827074d433acc; exit=0; EXPECT=matched; output-sha256=d7bf193da534deaccc72056b1dc281d50249abed32cebcea22f7898d53de06e7; output-bytes=28; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=7f5e026c3cb1/39 entries

- [x] G54: Sensor service config rejects unapproved channels and non-loopback API targets
  CHECK: node ..\scripts\run_gate.mjs KG_SENSOR_SERVICE_CONFIG_OK ..\.venv\Scripts\python.exe -m pytest tests\test_windows_sensor_service.py -q -k config
  EXPECT: KG_SENSOR_SERVICE_CONFIG_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=c141f29d2a4b875d46a5dd55ce07d2efa1916706d0dfdbe935733522d170a2f5; exit=0; EXPECT=matched; output-sha256=8bbe1d8b69f04127d86b73460f36984f2c8636b50afd95f278663aacebef8fe2; output-bytes=576; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G55: Sensor service worker launches only fixed collectors and stops its children
  CHECK: node ..\scripts\run_gate.mjs KG_SENSOR_SERVICE_WORKER_OK ..\.venv\Scripts\python.exe -m pytest tests\test_windows_sensor_service.py -q -k worker
  EXPECT: KG_SENSOR_SERVICE_WORKER_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=1f461041fe43bf71f5a417266e26723c3a94f803626c6c7ee155c8b0589af39b; exit=0; EXPECT=matched; output-sha256=434743eebd23294b0bdb39e1bf71dba10bec46ea6d16fa63879f7e059236a1b4; output-bytes=576; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G56: Desktop lifecycle writes and clears only explicitly authorized sensor-service config
  CHECK: node ..\scripts\run_gate.mjs KG_SENSOR_SERVICE_API_OK ..\.venv\Scripts\python.exe -m pytest tests\test_desktop_runtime.py -q -k service_config
  EXPECT: KG_SENSOR_SERVICE_API_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=b4ca8a46614222c15d771351e45c7ab78f1599bc1e4261cf80daff07b66e203b; exit=0; EXPECT=matched; output-sha256=1fead69cb3cab211275a1bddac3fb999c0053d7e03d3706d78534f003344cab4; output-bytes=573; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G57: Desktop installer declares machine service install and uninstall hooks for release 0.3.6
  CHECK: node ..\scripts\run_gate.mjs KG_SENSOR_SERVICE_PACKAGE_036_OK node ..\scripts\check_sensor_service_package.mjs
  EXPECT: KG_SENSOR_SERVICE_PACKAGE_036_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=ec06f517dd1046b5f5044f595a5f5e56d75f3ea52b7d17588bea5bd1b515c451; exit=0; EXPECT=matched; output-sha256=18b32728db3a83601f2ec0342af2b81efe503ec66b47a3d3801f73b895d83afd; output-bytes=62; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=7f5e026c3cb1/39 entries

- [x] G59: Full backend suite passes with Defender telemetry and synthetic lab evidence
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_LAB_POSTFORMAT_BACKEND_OK ..\.venv\Scripts\python.exe -m pytest -q
  EXPECT: KG_DEFENDER_LAB_POSTFORMAT_BACKEND_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=7544faa5b7f04cf8af517dcf84d2d59f946e57b862b74119f0ebbc68dd05ad24; exit=0; EXPECT=matched; output-sha256=d9a449f02a8c71aed7eade6efefd796a02a078f63748298f04c76d5a77541f0a; output-bytes=667; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G60: Desktop package rebuilds the 0.3.6 installer with the Defender integration
  CHECK: node ..\scripts\run_gate.mjs KG_DESKTOP_036_INSTALLER_OK npm.cmd run build:win
  EXPECT: KG_DESKTOP_036_INSTALLER_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=8403eb1d78e035f13dc40c6f10990932e348c483bf4497167250a8eaf1d576b1; exit=0; EXPECT=matched; output-sha256=53717298a148fe806a72fe19596a430173469656d72a913d1e73e3ea3a7a6463; output-bytes=23172; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=7f5e026c3cb1/39 entries

- [x] G61: Desktop network controls preserve explicit sign-in consent and show service diagnostics
  CHECK: node ..\scripts\run_gate.mjs KG_SENSOR_SERVICE_GUI_OK npm.cmd run test:e2e
  EXPECT: KG_SENSOR_SERVICE_GUI_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=aff5352171fdef3cce75976899aca960b9fa4fe942e910afcb21c2360e0df57f; exit=0; EXPECT=matched; output-sha256=d02daec037079121ac0b57d980dc5988231b29e8a6d8cf04b6e853973f9648d5; output-bytes=2091; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=7f5e026c3cb1/39 entries

- [x] G62: Desktop retries transient API exits with bounded backoff and a crash-loop limit
  CHECK: node ..\scripts\run_gate.mjs KG_DESKTOP_RECOVERY_POLICY_OK npm.cmd test
  EXPECT: KG_DESKTOP_RECOVERY_POLICY_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=112116d0344788307da4c5b33fdc8a632ad4976e764404d6d2868c1af2ddee35; exit=0; EXPECT=matched; output-sha256=52668b95059febcbf19200235ef407751f5516e87090e4d976e45f6fe9c79cee; output-bytes=735; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=7f5e026c3cb1/39 entries

- [x] G63: Desktop package declares the recovery policy and version 0.3.6
  CHECK: node ..\scripts\run_gate.mjs KG_SENSOR_SERVICE_036_PACKAGE_OK node ..\scripts\check_sensor_service_package.mjs
  EXPECT: KG_SENSOR_SERVICE_036_PACKAGE_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=8e4687c8aa6b9c6e0bf12831c2a66a2a2b59d97cf6f9c519ba730cb60506d5c5; exit=0; EXPECT=matched; output-sha256=18ab81cd261908d30d7bd8bd3538cebba9437f565c69b9c2f97489dd00580c51; output-bytes=62; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=7f5e026c3cb1/39 entries

- [x] G64: Windows service create, upgrade, recovery and uninstall SCM calls pass mocked lifecycle tests
  CHECK: node ..\scripts\run_gate.mjs KG_WINDOWS_SCM_LIFECYCLE_OK ..\.venv\Scripts\python.exe -m pytest tests\test_windows_sensor_service.py -q
  EXPECT: KG_WINDOWS_SCM_LIFECYCLE_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=f1f3c16710d1cd94130772d50459eeaf126e31c78f65d5be498a79750c663ba3; exit=0; EXPECT=matched; output-sha256=d21133757d3aeed331744c9209de3fbb47ae39d4b6ba87356c6ab0c6c9048614; output-bytes=576; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G58: Packaged sensor service worker validates config and exits cleanly for release 0.3.6
  CHECK: node ..\scripts\run_gate.mjs KG_SENSOR_SERVICE_036_SMOKE_OK node ..\scripts\smoke_sensor_service.mjs ..\backend\dist\KingsGuardRuntime\KingsGuardRuntime.exe
  EXPECT: KG_SENSOR_SERVICE_036_SMOKE_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=34648702a4f44f5c82e645b1a4c357a7afff36572edc376edfe3c1f51b75385b; exit=0; EXPECT=matched; output-sha256=b356fad5fee5c7dac8376482979f36d824a323177f8cfdcb379c14d6587c0119; output-bytes=58; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=7f5e026c3cb1/39 entries

- [x] G65: Coordinated-host rule fires only for ordered attack activity reaching three hosts in its window
  CHECK: node ..\scripts\run_gate.mjs KG_CROSS_HOST_CHAIN_OK ..\.venv\Scripts\python.exe -m pytest tests\test_detection_correlation.py -q -k cross_host_chain
  EXPECT: KG_CROSS_HOST_CHAIN_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=96f11fd1644191aaa235f2739577bfa870507f04942704a5eef0b0c660b03fb4; exit=0; EXPECT=matched; output-sha256=143be9d171d965f4522c787ecbc40253fee1fd83ecc76c451e8713fb9142be5a; output-bytes=571; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G66: Synthetic coordinated-host scenario matches its exact expected rule contract
  CHECK: node ..\scripts\run_gate.mjs KG_CROSS_HOST_SCENARIO_OK ..\.venv\Scripts\python.exe -m pytest tests\test_platform.py -q -k cross_host_chain
  EXPECT: KG_CROSS_HOST_SCENARIO_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=9d8392b17a42de334a5236e99a44938d401481382d1f98045f22308dc3d05558; exit=0; EXPECT=matched; output-sha256=245ab3c3056862d20bb01f0cf840febe2670ec81e14155fd61dde6f4d2e6236c; output-bytes=574; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G67: Python implementation and tests pass Ruff lint
  CHECK: node ..\scripts\run_gate.mjs KG_CROSS_HOST_RUFF_OK ..\.venv\Scripts\ruff.exe check sentinel tests migrations
  EXPECT: KG_CROSS_HOST_RUFF_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=cc70d2535e456a69650b262bc1262825e78dc78e2b855cea70c6bb5f4df33cd9; exit=0; EXPECT=matched; output-sha256=819b027838ef1f5ab4f72999bcc418dcd93a4f98206e23ee0de96bdfbc2c304d; output-bytes=41; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G68: Python implementation and tests pass Ruff formatting checks
  CHECK: node ..\scripts\run_gate.mjs KG_CROSS_HOST_FORMAT_OK ..\.venv\Scripts\ruff.exe format --check sentinel tests migrations
  EXPECT: KG_CROSS_HOST_FORMAT_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=eaaff9fc05b521778ada7c387c3c91355be619714031dbce84f30e7c20eb8e50; exit=0; EXPECT=matched; output-sha256=693fc4f42374e95f2ba71f1083d39e7d13f7f606fd5fe628cb66dba31c140507; output-bytes=51; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G69: Defender detections and failed remediation normalize into scoped alerts
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_EVENT_NORMALIZATION_OK ..\.venv\Scripts\python.exe -m pytest tests\test_windows_sensor.py -q -k defender
  EXPECT: KG_DEFENDER_EVENT_NORMALIZATION_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=ea2e1a9b506c496d8c25b36a80433296de5fa8a5f59b5c87e750a605c9fc8fd4; exit=0; EXPECT=matched; output-sha256=63a91fd119f839ce4035a0d83925241f1cef5bd2df54357360f187180a420ec7; output-bytes=583; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G70: Defender Operational is an allowlisted Windows channel; arbitrary channels remain rejected
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_CHANNEL_ALLOWLIST_OK ..\.venv\Scripts\python.exe -m pytest tests\test_windows_sensor_service.py tests\test_windows_sensor.py -q -k defender_channel
  EXPECT: KG_DEFENDER_CHANNEL_ALLOWLIST_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=88fe7cf38947ba3bcd8bc012e2d94e57804c06b823bc5793ef01c8b43a83bdc5; exit=0; EXPECT=matched; output-sha256=9918958e3f6f6810fa97c181ca78cf33533fede5282ad10503fa1bf9a85d6b48; output-bytes=581; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G71: Defender status and user-requested actions use fixed PowerShell operations with admin and local-desktop checks
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_CONTROL_BOUNDARY_OK ..\.venv\Scripts\python.exe -m pytest tests\test_windows_defender.py -q
  EXPECT: KG_DEFENDER_CONTROL_BOUNDARY_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=f86ef50e1b3d1bec95f15e30fefa972bed43e95d7897122aee15ade263260050; exit=0; EXPECT=matched; output-sha256=83c1ecf0c81f66d56451e383b45bdcda0d52b15949af43d647cdada99e9bf012; output-bytes=580; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G72: Protection center shows Defender posture, streaming state, events and confirmation-gated controls
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_GUI_036_OK npm.cmd run test:e2e -- --grep protection.center
  EXPECT: KG_DEFENDER_GUI_036_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=9622a3a70108e4971b6828c530305b046bc40120d0b7de5009b662f686fdb9df; exit=0; EXPECT=matched; output-sha256=6f8ce76601672705b2d65e10c5e302681e25831cdfcf2f22e490ad27bfdc30d9; output-bytes=1639; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=7f5e026c3cb1/39 entries

- [x] G73: Frontend production build passes with the Defender event stream
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_FRONTEND_BUILD_036_OK npm.cmd run build
  EXPECT: KG_DEFENDER_FRONTEND_BUILD_036_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=48a2f40154d3308c84843a3203a1d2074367ce4ef76266c9316ebae9d4af997a; exit=0; EXPECT=matched; output-sha256=c660ffe0a6471c267afcb6744c7a1f085327ea0c853d4b7ed9400fedc436adf3; output-bytes=708; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=7f5e026c3cb1/39 entries

- [x] G74: Python code and tests pass Ruff lint after the Defender lab addition
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_LAB_RUFF_OK ..\.venv\Scripts\ruff.exe check sentinel tests migrations
  EXPECT: KG_DEFENDER_LAB_RUFF_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=8039ab751e8b7220058829840f857da28940f7e44ccf093d70c694f02647e29a; exit=0; EXPECT=matched; output-sha256=8aff38b4bc28f50649e8046f4536760d49957491921346b1d9174cf7a9825fd8; output-bytes=43; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G75: Python code and tests pass Ruff formatting after the Defender lab addition
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_LAB_FORMAT_OK ..\.venv\Scripts\ruff.exe format --check sentinel tests migrations
  EXPECT: KG_DEFENDER_LAB_FORMAT_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=3832044afe1ab7829eb7c89aa138c2adacb3681da500723be0cc326eb103bed0; exit=0; EXPECT=matched; output-sha256=376f07be4f713f1c83a22d96d1bc18aca2dd90d005fbbe7cf6949baecf168cfd; output-bytes=53; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G76: Defender telemetry is preselected in the authorized local sensor setup
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_DEFAULT_SOURCE_OK npm.cmd run test:e2e -- --grep Defender.channel.is.selected.by.default
  EXPECT: KG_DEFENDER_DEFAULT_SOURCE_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=d370c18139c4c238d9feddc8506264c20102aa32e50eb35f46a1bbbec53ae66b; exit=0; EXPECT=matched; output-sha256=c9b3ec3c9bb9daca806c391f0cfcf6a827d4ae96d5927426d54db4e3074cb898; output-bytes=1658; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=7f5e026c3cb1/39 entries

- [x] G77: Synthetic Defender remediation failure flows through EDR ingestion, detection and incident evidence
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_LAB_POSTFORMAT_PIPELINE_OK ..\.venv\Scripts\python.exe -m pytest tests\test_platform.py -q -k defender_remediation_failure
  EXPECT: KG_DEFENDER_LAB_POSTFORMAT_PIPELINE_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=8c34311afa56d32e5fc41b75aec083931a6ad10b9f6dfd2ac5b3be7d0bf16b89; exit=0; EXPECT=matched; output-sha256=bfa56ae6108ffaaf7abf3d61495f4e3d8681f1327537653b6fe9ba1122db81fb; output-bytes=587; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=7f5e026c3cb1/39 entries

- [x] G78: Simulation Lab UI presents the detected Defender remediation failure scenario
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_LAB_E2E_OK npm.cmd run test:e2e -- --grep remediation.failure
  EXPECT: KG_DEFENDER_LAB_E2E_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=41fa4aa121fe45b340728910f9c89134486e57340f4dc6623037aa6dc30a1350; exit=0; EXPECT=matched; output-sha256=8d559fab50d9033eb560e7d20ef55ce602a040ba2eab387241f1b7c855f74709; output-bytes=1622; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=7f5e026c3cb1/39 entries

- [x] G79: Windows Firewall adapter accepts only public IPs, bounded TTLs, and fixed reversible rules
  CHECK: node ..\scripts\run_gate.mjs KG_FIREWALL_ADAPTER_OK ..\.venv\Scripts\python.exe -m pytest tests\test_windows_firewall.py -q
  EXPECT: KG_FIREWALL_ADAPTER_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=9eb978f737efa1142607bced46fc3eefb948fd2e8914664f31448a310060cb4c; exit=0; EXPECT=matched; output-sha256=bd14aaa8fc477d56036a64f1137b7c5b72ef7594d0b8165454385f69320022b9; output-bytes=571; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=0341e8b9e579/40 entries

- [x] G80: Live firewall actions remain opt-in, evidence-linked, independently approved, and stop-aware
  CHECK: node ..\scripts\run_gate.mjs KG_LIVE_FIREWALL_POLICY_OK ..\.venv\Scripts\python.exe -m pytest tests\test_platform.py -q -k live_firewall
  EXPECT: KG_LIVE_FIREWALL_POLICY_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=0731f66fbdea2c6109c2a43119d95894b0465a94c3c8bf55cb51827daecbd7fe; exit=0; EXPECT=matched; output-sha256=3599cbb92a8538fd39e971869436619925e1d540cd4cf7bea1fb7fb2e1825023; output-bytes=575; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=0341e8b9e579/40 entries

- [x] G81: Response center clearly gates and describes a live Windows Firewall request
  CHECK: node ..\scripts\run_gate.mjs KG_LIVE_FIREWALL_E2E_OK npm.cmd run test:e2e -- --grep live.firewall
  EXPECT: KG_LIVE_FIREWALL_E2E_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=d44c22ad0319c395f5e807f5de7c47b76049a7ae77b3398e19e74297bea2da2d; exit=0; EXPECT=matched; output-sha256=93c1a1dd6cf59cffaff2d33dfb98d7b79461e437bb5715b97d3beffa676f8d02; output-bytes=1619; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=0341e8b9e579/40 entries

- [x] G82: Full backend suite passes with the live firewall adapter boundary
  CHECK: node ..\scripts\run_gate.mjs KG_LIVE_FIREWALL_BACKEND_OK ..\.venv\Scripts\python.exe -m pytest -q
  EXPECT: KG_LIVE_FIREWALL_BACKEND_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=9a6c43bfc08f9b2e6213520a22b43a1233e67b8c6ea1b6db985491a2f5f2041f; exit=0; EXPECT=matched; output-sha256=229967336c5bb95e495dab7d76e139eb66b342152fb03bece553ce78d294c938; output-bytes=738; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=0341e8b9e579/40 entries

- [x] G83: Frontend production bundle builds with response controls
  CHECK: node ..\scripts\run_gate.mjs KG_LIVE_FIREWALL_BUILD_OK npm.cmd run build
  EXPECT: KG_LIVE_FIREWALL_BUILD_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=aeea3a9a2eede6f9bbc11326c7441fe471e3147d32bbf8e06536f8c69c7af2ca; exit=0; EXPECT=matched; output-sha256=d81d2939fe3dac0b40ec18297ba468b3f581996cb46338869a48642870dca3d3; output-bytes=700; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=0341e8b9e579/40 entries

- [x] G84: Changed Python source and tests pass Ruff lint
  CHECK: node ..\scripts\run_gate.mjs KG_LIVE_FIREWALL_RUFF_OK ..\.venv\Scripts\ruff.exe check sentinel tests migrations
  EXPECT: KG_LIVE_FIREWALL_RUFF_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=30822da2bbca42aee23131c828e7df2441db002cf033df1b09d8b2d7305f5521; exit=0; EXPECT=matched; output-sha256=9db3808a9fcb050a254baa2b6ca5f8a83d7dd3f67415d9e2e9fd78aa5b2c6a0f; output-bytes=44; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=0341e8b9e579/40 entries

- [x] G85: Changed Python source and tests pass Ruff formatting
  CHECK: node ..\scripts\run_gate.mjs KG_LIVE_FIREWALL_FORMAT_OK ..\.venv\Scripts\ruff.exe format --check sentinel tests migrations
  EXPECT: KG_LIVE_FIREWALL_FORMAT_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=9cfebc298ca546d1a74130af1283dfac820dc1900e9d079ea0c8d14204f102de; exit=0; EXPECT=matched; output-sha256=ea52209e4f71ace63e92c7742a6679776b4986873876eb71025374a6b55c513b; output-bytes=54; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=0341e8b9e579/40 entries

- [x] G86: Desktop documentation and package metadata describe release 0.3.7
  CHECK: node ..\scripts\run_gate.mjs KG_DESKTOP_DOCS_037_OK node ..\scripts\check_desktop_docs.mjs
  EXPECT: KG_DESKTOP_DOCS_037_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=1e185a97cf4834a8836ca34d075dadf87cb9f9ac9969ab43c38e91ac478aace5; exit=0; EXPECT=matched; output-sha256=f53cf6b00d68cdcdb2486fad3a59f33edb283a3925b042be9885f48a2ae50335; output-bytes=42; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=0341e8b9e579/40 entries

- [x] G87: Windows desktop installer builds for version 0.3.7
  CHECK: node ..\scripts\run_gate.mjs KG_DESKTOP_037_INSTALLER_OK npm.cmd run build:win
  EXPECT: KG_DESKTOP_037_INSTALLER_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=f98c97e5a806491aedc0fc5c3275bf5c03d3bdc71700c33febfa48ee1fbffc74; exit=0; EXPECT=matched; output-sha256=2d33b432c4c2decbadc54fc3e6f3abf2fde13d59615e6e6bbd52984f9a27b999; output-bytes=23107; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=0341e8b9e579/40 entries

- [x] G88: Packaged Windows service worker passes idle and shutdown smoke test for release 0.3.7
  CHECK: node ..\scripts\run_gate.mjs KG_SENSOR_SERVICE_037_SMOKE_OK node ..\scripts\smoke_sensor_service.mjs ..\backend\dist\KingsGuardRuntime\KingsGuardRuntime.exe
  EXPECT: KG_SENSOR_SERVICE_037_SMOKE_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=ef2b81c3f7e2a56097ab37cad2685366471f64904cc5b80de984d1421419c846; exit=0; EXPECT=matched; output-sha256=8d9a8e7b47a045f7d4f63700a87a2e34b1466e800f1bf794055a63f335afe402; output-bytes=58; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=0341e8b9e579/40 entries

- [x] G89: Firewall verification inspects only the action's exact rules and scheduled rollback task
  CHECK: node ..\scripts\run_gate.mjs KG_FIREWALL_VERIFY_ADAPTER_OK ..\.venv\Scripts\python.exe -m pytest tests\test_windows_firewall.py -q -k verification
  EXPECT: KG_FIREWALL_VERIFY_ADAPTER_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=e126814a10a6757366e698191ebc900a0600f429fb2dbae9d13e581825b98841; exit=0; EXPECT=matched; output-sha256=f9678daf33a87a114208b7fa43b43d1b99ed60b3298ace92b7f2689d67bea5fd; output-bytes=578; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=0341e8b9e579/40 entries

- [x] G90: Firewall verification is local, role-checked, audited, and reconciles rollback state
  CHECK: node ..\scripts\run_gate.mjs KG_FIREWALL_VERIFY_POLICY_OK ..\.venv\Scripts\python.exe -m pytest tests\test_platform.py -q -k live_firewall_verification
  EXPECT: KG_FIREWALL_VERIFY_POLICY_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=5d4a7712ac778dadd7ad8866c8543547cef453dc5dd60fdd363ad88cf46b95db; exit=0; EXPECT=matched; output-sha256=80e8cb160277783b6d94ba07f9428be82c045b00598c270b71562423a4e77f01; output-bytes=577; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=0341e8b9e579/40 entries

- [x] G91: Response Center exposes rule verification and rollback confirmation clearly
  CHECK: node ..\scripts\run_gate.mjs KG_FIREWALL_VERIFY_E2E_OK npm.cmd run test:e2e -- --grep firewall.verification
  EXPECT: KG_FIREWALL_VERIFY_E2E_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=e3e37200c25eb4f4e05c8b42b58aa86be6165b1ab640b54fdc0cb64b2467c150; exit=0; EXPECT=matched; output-sha256=36daba80216717b0f8bed7d416407b41562f1ed941c97aad04586aaeefdd9b71; output-bytes=1617; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=0341e8b9e579/40 entries

- [x] G92: Full backend suite passes with Firewall verification
  CHECK: node ..\scripts\run_gate.mjs KG_FIREWALL_VERIFY_BACKEND_OK ..\.venv\Scripts\python.exe -m pytest -q
  EXPECT: KG_FIREWALL_VERIFY_BACKEND_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=8f29eddff0ef6f299bb2b52c79e0112558d8c122edc6e17dd63bf1b6fe1e00a6; exit=0; EXPECT=matched; output-sha256=502e927be8dd672b1990fac42aa3afb3198c6e994c5b514a8ee479b49b5215d9; output-bytes=740; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=0341e8b9e579/40 entries

- [x] G93: Frontend production bundle builds with Firewall verification controls
  CHECK: node ..\scripts\run_gate.mjs KG_FIREWALL_VERIFY_BUILD_OK npm.cmd run build
  EXPECT: KG_FIREWALL_VERIFY_BUILD_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=3431d18ba353d80225dc9a5f4b44c750345f0f3b96f8792db94fb5f7d2aa497f; exit=0; EXPECT=matched; output-sha256=7b8c4b46b8bbbaee73f4987f0e200448c259025b1fb1c07b4c8cfd2b9e91bd57; output-bytes=701; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=0341e8b9e579/40 entries

- [x] G94: Python source and tests pass Ruff lint after Firewall verification
  CHECK: node ..\scripts\run_gate.mjs KG_FIREWALL_VERIFY_RUFF_OK ..\.venv\Scripts\ruff.exe check sentinel tests migrations
  EXPECT: KG_FIREWALL_VERIFY_RUFF_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=71b910e18c12f1b258039c9c2f01aa4d6e4d879e5f123ede9176bb63151c4ec3; exit=0; EXPECT=matched; output-sha256=b334fd9cd60577dd96bc087bc6dcc6feedaf37cae4a273eca043d3e8e4d03aab; output-bytes=46; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=0341e8b9e579/40 entries

- [x] G95: Python source and tests pass Ruff formatting after Firewall verification
  CHECK: node ..\scripts\run_gate.mjs KG_FIREWALL_VERIFY_FORMAT_OK ..\.venv\Scripts\ruff.exe format --check sentinel tests migrations
  EXPECT: KG_FIREWALL_VERIFY_FORMAT_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=92068b67d84c9469e48d173cbfb67f37acab2a43c98a1c62587ae0487ec7ae5b; exit=0; EXPECT=matched; output-sha256=7846391e3d32475356bf8a9c0df694f1b44e0b8120efc87ed699a1c53b485531; output-bytes=56; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=0341e8b9e579/40 entries

- [x] G96: Desktop documentation describes verified Firewall rule state for release 0.3.8
  CHECK: node ..\scripts\run_gate.mjs KG_DESKTOP_DOCS_038_OK node ..\scripts\check_desktop_docs.mjs
  EXPECT: KG_DESKTOP_DOCS_038_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=5cf63b2b754774d94eff4b5dec94b2074e037e31fa8fe1cfdcaa251d780dff86; exit=0; EXPECT=matched; output-sha256=e0b304cee0fe4236b03ae8cf855910ef63632256cd7a65dba8882cf6c3c133bf; output-bytes=42; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=0341e8b9e579/40 entries

- [x] G97: Desktop package metadata and service installer checks match release 0.3.8
  CHECK: node ..\scripts\run_gate.mjs KG_SENSOR_SERVICE_PACKAGE_038_OK node ..\scripts\check_sensor_service_package.mjs
  EXPECT: KG_SENSOR_SERVICE_PACKAGE_038_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=314a8b0795af55d5f82e5fd3f46f9f575f9f5a3c41fd90aa9bf5054b64aa685e; exit=0; EXPECT=matched; output-sha256=2a058942d9ac9a66d12cd44baf7714aef45100f27ec6adb657db5912a5a0e9d5; output-bytes=62; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=0341e8b9e579/40 entries

- [x] G98: Windows desktop installer builds for version 0.3.8
  CHECK: node ..\scripts\run_gate.mjs KG_DESKTOP_038_INSTALLER_OK npm.cmd run build:win
  EXPECT: KG_DESKTOP_038_INSTALLER_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=7dd1fa80138ee9f4dd4de1653228b663e8156d5ca00b9fa6aaa2a65b0f1b7b80; exit=0; EXPECT=matched; output-sha256=c5f1ad378ef432280c3ef97d88ffdaaf3a4c4247b703e65e86bdd2f5790ba5cf; output-bytes=23107; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=0341e8b9e579/40 entries

- [x] G99: Packaged Windows service worker passes idle and shutdown smoke test for release 0.3.8
  CHECK: node ..\scripts\run_gate.mjs KG_SENSOR_SERVICE_038_SMOKE_OK node ..\scripts\smoke_sensor_service.mjs ..\backend\dist\KingsGuardRuntime\KingsGuardRuntime.exe
  EXPECT: KG_SENSOR_SERVICE_038_SMOKE_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=b6e12be1c5c552d72ef59aacc9cb67a4c2a0c72548c6d0573d3f10bce6180700; exit=0; EXPECT=matched; output-sha256=be545f845a34eb2890ac78033b184028bcebeeaa0ce92e2277be762791016329; output-bytes=58; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=0341e8b9e579/40 entries

- [x] G100: Defender activity reader returns only mapped events from a bounded recent window
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_ACTIVITY_READER_OK ..\.venv\Scripts\python.exe -m pytest tests\test_windows_defender.py -q -k activity_reader
  EXPECT: KG_DEFENDER_ACTIVITY_READER_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=0136e1644a6b7caaa5074e40a486a0a24c11a12cb4a6fdc33f8d19328face8c0; exit=0; EXPECT=matched; output-sha256=1c19d3e7b6531690348c7244b8c97fb4371b2cfa3df4224b433c8eb1991d325d; output-bytes=579; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=0341e8b9e579/40 entries

- [x] G101: Defender event-log PowerShell query passes syntax parsing without execution
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_ACTIVITY_POWERSHELL_OK ..\.venv\Scripts\python.exe -m pytest tests\test_windows_defender.py -q -k activity_powershell_parser
  EXPECT: KG_DEFENDER_ACTIVITY_POWERSHELL_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=6ea68113b5f42c946478f0cddd1cee6c4d7e203ed42de74980ab8c52ac2d87f0; exit=0; EXPECT=matched; output-sha256=9a5880969ccda0ccff2c3ba4ea43c059927fca99c2d7fe9f94989916ce0e1e9a; output-bytes=583; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=0341e8b9e579/40 entries

- [x] G102: Activity endpoint enforces authenticated local-desktop access
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_ACTIVITY_API_OK ..\.venv\Scripts\python.exe -m pytest tests\test_windows_defender.py -q -k api_protection_controls
  EXPECT: KG_DEFENDER_ACTIVITY_API_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=5ce58fb31370e44bba76872d872654d22bdf9d64c0e79027394fddfb63d2aa6e; exit=0; EXPECT=matched; output-sha256=92de04e82d458332776f753a003ba52a121e88a38f813bc709497e507aec96ee; output-bytes=576; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=0341e8b9e579/40 entries

- [x] G103: Response Center renders bounded Defender scan and protection activity states
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_ACTIVITY_E2E_OK npm.cmd run test:e2e -- --grep Defender.activity
  EXPECT: KG_DEFENDER_ACTIVITY_E2E_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=39c1f5fde0ee88eec428361d88aae7a2a29896519c0b4b73232728857ab073c4; exit=0; EXPECT=matched; output-sha256=a0d56860a65bf9bea6e6b776366a5c3a6f073dcd458a6fb1cd77b8e4a0e51150; output-bytes=1640; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=0341e8b9e579/40 entries

- [x] G104: Full backend regression suite passes with Defender activity
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_ACTIVITY_BACKEND_OK ..\.venv\Scripts\python.exe -m pytest -q
  EXPECT: KG_DEFENDER_ACTIVITY_BACKEND_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=f085340dcfcdcbfdb8fed05e0019e62e458efae333b1269ff4b97604f7d3c723; exit=0; EXPECT=matched; output-sha256=96dc4477a5ba85f032fdd538e8ed8b7cd984631a572f7af6e3d1021ba1729869; output-bytes=742; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=0341e8b9e579/40 entries

- [x] G105: Frontend production bundle builds with Defender activity
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_ACTIVITY_BUILD_OK npm.cmd run build
  EXPECT: KG_DEFENDER_ACTIVITY_BUILD_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=020bee8a7ab666ef6fa36309e63fed9b44fae445aa1fe8a327e3c8add5ef8bf7; exit=0; EXPECT=matched; output-sha256=c97f6502e73a78143a969285d8b3c0ec3f3973bd0e3524bd07560085b6c4944e; output-bytes=704; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=0341e8b9e579/40 entries

- [x] G106: Full dashboard end-to-end suite passes with Defender activity
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_ACTIVITY_FULL_E2E_OK npm.cmd run test:e2e
  EXPECT: KG_DEFENDER_ACTIVITY_FULL_E2E_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=527ede8a86149b177caf30e5489ddf71118ec92e08fc669604230b988daea41e; exit=0; EXPECT=matched; output-sha256=7ee134e69f8ee1c6974e5b254ec04f48198e3b2b373d91aafdd019e7c82d6e2e; output-bytes=2570; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=0341e8b9e579/40 entries

- [x] G107: Changed Python source and tests pass Ruff lint and formatting
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_ACTIVITY_RUFF_OK ..\.venv\Scripts\ruff.exe check sentinel tests migrations
  EXPECT: KG_DEFENDER_ACTIVITY_RUFF_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=0dd39728c0fc68924f747692f50b87a92455a946816d3f3ffb939d4370de44ae; exit=0; EXPECT=matched; output-sha256=ba545d7ec9683ad846e00baf10036e49af5a7907aea671361e684fd73e8e3998; output-bytes=48; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=0341e8b9e579/40 entries

- [x] G108: Python source and tests pass Ruff formatting checks
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_ACTIVITY_FORMAT_OK ..\.venv\Scripts\ruff.exe format --check sentinel tests migrations
  EXPECT: KG_DEFENDER_ACTIVITY_FORMAT_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=7c9701b06457b1f6aecac7f55d8a0029672f65a994172cf794e6c591e1648639; exit=0; EXPECT=matched; output-sha256=cc8dafbd5c6fc4151f3840985b4cf79e7dd8e31633e9048440877a89e623bb24; output-bytes=58; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=0341e8b9e579/40 entries

- [x] G109: Documentation describes Defender activity for release 0.3.9
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_ACTIVITY_DOCS_OK node ..\scripts\check_desktop_docs.mjs
  EXPECT: KG_DEFENDER_ACTIVITY_DOCS_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=625f45673a8e2ea5e8c2d001d1a25cb9bbd1849cf402a686e1e1e204c8e443d0; exit=0; EXPECT=matched; output-sha256=ac283e7aea5527634f988b91f010729278042016decca05c18b527698c20d19c; output-bytes=48; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=0341e8b9e579/40 entries

- [x] G110: Desktop package and service installer checks match release 0.3.9
  CHECK: node ..\scripts\run_gate.mjs KG_SENSOR_SERVICE_PACKAGE_039_OK node ..\scripts\check_sensor_service_package.mjs
  EXPECT: KG_SENSOR_SERVICE_PACKAGE_039_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=931c6f681d09b9819a33683abba2553dad6c9c4cfd3cbc3978e644f0de09805d; exit=0; EXPECT=matched; output-sha256=0bf143007b6d3a598cb9f0d6a876033a9723c2420165cde87f58b5e4a5503e8b; output-bytes=62; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=0341e8b9e579/40 entries

- [x] G111: Packaged Windows service worker passes smoke test for release 0.3.9
  CHECK: node ..\scripts\run_gate.mjs KG_SENSOR_SERVICE_039_SMOKE_OK node ..\scripts\smoke_sensor_service.mjs ..\backend\dist\KingsGuardRuntime\KingsGuardRuntime.exe
  EXPECT: KG_SENSOR_SERVICE_039_SMOKE_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=07ea9c464d11ded99b57d321b7070a7934b661d11d355c2e23412a7a7cc66608; exit=0; EXPECT=matched; output-sha256=ebb2720512969de582600ca83fca31f0477da55d880e89dda15b3c83ea13b28f; output-bytes=58; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=0341e8b9e579/40 entries

- [x] G112: Windows desktop installer builds for version 0.3.9
  CHECK: node ..\scripts\run_gate.mjs KG_DESKTOP_039_INSTALLER_OK npm.cmd run build:win
  EXPECT: KG_DESKTOP_039_INSTALLER_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=b5ea95a3bec296ee142610a9e3363ba7cd0c0482cbfd504ef3f8081a58c9604c; exit=0; EXPECT=matched; output-sha256=f13390aceb22f85bed0c1fe5ee244f4f1371c9d541fd3ae96e08c2e81ef208a0; output-bytes=23107; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=0341e8b9e579/40 entries

- [x] G113: Scan events expose only hashed scan references and normalized scan type
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_SCAN_REFERENCE_OK ..\.venv\Scripts\python.exe -m pytest tests\test_windows_defender.py -q -k scan_activity_schema
  EXPECT: KG_DEFENDER_SCAN_REFERENCE_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=d2ada2016ca81c80c5dd33b90f05d767b10a8d5726985cf43b56ea4240f62bb1; exit=0; EXPECT=matched; output-sha256=ced48c8970d8b3b3480d208e07df1ffbe97bc3eb9dca38a9a316c1f8de469bc9; output-bytes=578; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=0341e8b9e579/40 entries

- [x] G114: Fixed Defender scan requests return a bounded request timestamp
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_SCAN_REQUEST_TIME_OK ..\.venv\Scripts\python.exe -m pytest tests\test_windows_defender.py -q -k actions_launch_only_fixed_scripts
  EXPECT: KG_DEFENDER_SCAN_REQUEST_TIME_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=601e665fdc263f546ef2364ca3b4f696ca43093384474618bce706672455203f; exit=0; EXPECT=matched; output-sha256=e487a28fe3263b10d3855e7f9a26e282d9b4962ccec6b6c27683087906b78343; output-bytes=581; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=0341e8b9e579/40 entries

- [x] G115: Endpoint page tracks Defender scan start, completion and cancellation conservatively
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_SCAN_TRACKING_E2E_OK npm.cmd run test:e2e -- --grep Defender.scan.tracking
  EXPECT: KG_DEFENDER_SCAN_TRACKING_E2E_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=acf029c802ba1f60ae573c30b414b9ac6364b84d698227f38cb161d3cf358059; exit=0; EXPECT=matched; output-sha256=3f0f68a15ff971d418a8bcf0e2b51b02d96f011d41b74eb2f7197e0183750d96; output-bytes=1647; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=0341e8b9e579/40 entries

- [x] G116: Full backend suite passes with scan lifecycle tracking
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_SCAN_BACKEND_OK ..\.venv\Scripts\python.exe -m pytest -q
  EXPECT: KG_DEFENDER_SCAN_BACKEND_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=1cd140438636e213cc2f483f8a85100953d6b8dd2575c4acd188c77bab2ab941; exit=0; EXPECT=matched; output-sha256=46b9a7c0110ea721d9082e09d43a37123d14b3cb45d0f97e609375f970ae4ee9; output-bytes=738; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=0341e8b9e579/40 entries

- [x] G117: Frontend production bundle builds with scan tracking
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_SCAN_BUILD_OK npm.cmd run build
  EXPECT: KG_DEFENDER_SCAN_BUILD_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=8f06af2870f2d821defab7376c962d06162667544159cbc000ce9107635b1e03; exit=0; EXPECT=matched; output-sha256=838bfa761b70dbbedea63fcd275dd13bd9fcbc122e65f556b5b31ea503e7ab1d; output-bytes=700; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=0341e8b9e579/40 entries

- [x] G118: Full dashboard end-to-end suite passes with scan tracking
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_SCAN_FULL_E2E_OK npm.cmd run test:e2e
  EXPECT: KG_DEFENDER_SCAN_FULL_E2E_OK
  CWD: frontend
  EVIDENCE: automatic-evidence=v1; definition-sha256=5c3edc95a0335cc2d5b77923001f869f194bdb895668b7a7e4eb523993b28d80; exit=0; EXPECT=matched; output-sha256=5f884de82d8e83128f71a9806c959655e14023a2fe84d9949d29214d038cf902; output-bytes=2707; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\frontend; path=0341e8b9e579/40 entries

- [x] G119: Python source and tests pass Ruff lint
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_SCAN_RUFF_OK ..\.venv\Scripts\ruff.exe check sentinel tests migrations
  EXPECT: KG_DEFENDER_SCAN_RUFF_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=473eb26a714b8a9cf3e3f02d584bf2a04a7169100dc4b0c1f9eda00f1b1d2eee; exit=0; EXPECT=matched; output-sha256=2a86224cd59cce4498d98f939ca7087b5a8b2a69ef7f0f12c74ee55275823d34; output-bytes=44; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=0341e8b9e579/40 entries

- [x] G120: Python source and tests pass Ruff formatting
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_SCAN_FORMAT_OK ..\.venv\Scripts\ruff.exe format --check sentinel tests migrations
  EXPECT: KG_DEFENDER_SCAN_FORMAT_OK
  CWD: backend
  EVIDENCE: automatic-evidence=v1; definition-sha256=142be6e58b8a4f050a7ae37f403cd7f9a1073a51d6339bf7fe23e3d0673928fa; exit=0; EXPECT=matched; output-sha256=98ad39f91c44556421d2c394621622cfe6c7d01deb404786871715be9118ba6c; output-bytes=54; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\backend; path=0341e8b9e579/40 entries

- [x] G121: Desktop documentation describes scan lifecycle tracking for release 0.3.10
  CHECK: node ..\scripts\run_gate.mjs KG_DEFENDER_SCAN_DOCS_OK node ..\scripts\check_desktop_docs.mjs
  EXPECT: KG_DEFENDER_SCAN_DOCS_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=e5b1e5be74ee75c7cc8ada12b9338c83f209155eb338800c6fb10512c5d864ca; exit=0; EXPECT=matched; output-sha256=2b5422c1b2fbf3c4253a6bd06e1ae91ca799ebbfd5b77e5fd74c554933eeccb2; output-bytes=44; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=0341e8b9e579/40 entries

- [x] G122: Package metadata and service installer checks match release 0.3.10
  CHECK: node ..\scripts\run_gate.mjs KG_SENSOR_SERVICE_PACKAGE_0310_OK node ..\scripts\check_sensor_service_package.mjs
  EXPECT: KG_SENSOR_SERVICE_PACKAGE_0310_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=126988e75842294a2bdec883379287857b3f5ae7b5d007294d7b6e6a1a44d8cd; exit=0; EXPECT=matched; output-sha256=abcda3fe223161f93c5fab4d45c5573b28b68cdecf388d6c7601b1af995ccb53; output-bytes=63; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=0341e8b9e579/40 entries

- [x] G123: Packaged Windows service worker passes smoke test for release 0.3.10
  CHECK: node ..\scripts\run_gate.mjs KG_SENSOR_SERVICE_0310_SMOKE_OK node ..\scripts\smoke_sensor_service.mjs ..\backend\dist\KingsGuardRuntime\KingsGuardRuntime.exe
  EXPECT: KG_SENSOR_SERVICE_0310_SMOKE_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=a502ecdcf5372d0c785a4c300281e9e93702b7891942ed8a44e1c1e365159536; exit=0; EXPECT=matched; output-sha256=436936295d97696c360aff590a520281676e7997a9e08e6dd888e038da5685c5; output-bytes=59; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=0341e8b9e579/40 entries

- [x] G124: Windows desktop installer builds for version 0.3.10
  CHECK: node ..\scripts\run_gate.mjs KG_DESKTOP_0310_INSTALLER_OK npm.cmd run build:win
  EXPECT: KG_DESKTOP_0310_INSTALLER_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=fc8b4d413769cf01eec0dfc9ad17bfd1aa52646303f209785b197ef388f37ad8; exit=0; EXPECT=matched; output-sha256=97b4c631d5d01001645e150197871fc241306aee81c77c2a922954b4c55e0c5c; output-bytes=23114; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=0341e8b9e579/40 entries

- [x] G125: Signed release build policy requires certificate, password, and expected publisher
  CHECK: node ..\scripts\run_gate.mjs KG_WINDOWS_SIGNING_POLICY_TESTS_OK npm.cmd test
  EXPECT: KG_WINDOWS_SIGNING_POLICY_TESTS_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=995218c3a307fdde4ce1cdc077621bb4fe692581b2189b8ea8e4026bf7b78e13; exit=0; EXPECT=matched; output-sha256=dd1741aa0f39e61971879859a3960a97461f91b615b32c4317f91c6794339c4a; output-bytes=1166; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=0341e8b9e579/40 entries

- [x] G126: Installer verification rejects malformed or untrusted signatures
  CHECK: node ..\scripts\run_gate.mjs KG_WINDOWS_SIGNING_VERIFY_TESTS_OK node ..\scripts\test_windows_signing.mjs
  EXPECT: KG_WINDOWS_SIGNING_VERIFY_TESTS_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=67c6e217cf5daf462aee3442123e514bb5dc2631aaa3511bb964435976ed9540; exit=0; EXPECT=matched; output-sha256=7d848b5b143ec03cadef7c93357f82810186dff3c2b99c49ff39d9aedaab43f3; output-bytes=70; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=0341e8b9e579/40 entries

- [x] G127: GitHub Windows release workflow requires signing secrets and verifies its artifact
  CHECK: node ..\scripts\run_gate.mjs KG_WINDOWS_SIGNING_WORKFLOW_OK node ..\scripts\check_windows_signing_workflow.mjs
  EXPECT: KG_WINDOWS_SIGNING_WORKFLOW_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=176df7cc208ee1ab96f5c193a5b0d9228d3f7d9a2c48c786c46e888e07e71f96; exit=0; EXPECT=matched; output-sha256=58be97262a5f8f0b2358fccd7ba27a1df8d34774de760fa20d2d3c6b4d55de4d; output-bytes=62; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=0341e8b9e579/40 entries

- [x] G128: Package metadata checks describe release-signing support for version 0.3.11
  CHECK: node ..\scripts\run_gate.mjs KG_SENSOR_SERVICE_PACKAGE_0311_OK node ..\scripts\check_sensor_service_package.mjs
  EXPECT: KG_SENSOR_SERVICE_PACKAGE_0311_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=8cbe086899606914c25f2ca7a9cfdc78e47d95aad688fc4c80cd4118e5c0fb9f; exit=0; EXPECT=matched; output-sha256=f7e8f8ab18d7d72d5181ef81022e9193043f0477e6df23a44b0c906dd23debdc; output-bytes=63; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=0341e8b9e579/40 entries

- [x] G129: Deployment documentation describes signed CI artifacts and unsigned development builds
  CHECK: node ..\scripts\run_gate.mjs KG_SIGNED_RELEASE_DOCS_OK node ..\scripts\check_desktop_docs.mjs
  EXPECT: KG_SIGNED_RELEASE_DOCS_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=3d913b49e0793f9ccce94f6c0acce657f7e12751483152783db19f76182b64c8; exit=0; EXPECT=matched; output-sha256=7b7eda4602078b65a33a75e0e21ccda6bb6736961f8fc03413e904196735be11; output-bytes=45; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=0341e8b9e579/40 entries

- [x] G130: Version 0.3.11 unsigned development installer builds with explicit labeling
  CHECK: node ..\scripts\run_gate.mjs KG_INSTALLER_UNSIGNED_DEVELOPMENT_BUILD_OK npm.cmd run build:win
  EXPECT: KG_INSTALLER_UNSIGNED_DEVELOPMENT_BUILD_OK
  CWD: desktop
  EVIDENCE: automatic-evidence=v1; definition-sha256=8fd70c2a68a2c510afe6941892772df2cdc60ef9fc597c9e2031169dc48f439c; exit=0; EXPECT=matched; output-sha256=baf2be0e1a1525cfba1079f49049c381f264af4e86e5257f587f08eb3bfd70ac; output-bytes=23172; shell=C:\WINDOWS\system32\cmd.exe; cwd=C:\Users\bradk\SENTINEL\desktop; path=0341e8b9e579/40 entries
