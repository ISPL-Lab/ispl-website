# V0.1c
- Original GLB preserved. 30000 triangles, 24612 vertices, one mesh/material/embedded JPEG. No skin or animations.
- Offline Three.js r170 viewer from PI-02 dependencies, independent launcher and acceptance export.
- Browser rendering not tested here. Front assumes +Z.

## V0.2
- Independent scrollable demo, transparent Three.js avatar, raycast hit testing, fixed positioning, drag and click, local position and session chat history, local navigation replies, reduced motion and hidden-tab throttling.
- No rigging, no AI API, no production site changes.

## V0.3
- 新增三骨架 GLB（Pelvis、Chest、Head）及空間平滑蒙皮；原始 emily.glb 保留。
- 局部點頭、歪頭、轉頭、胸部微動；問候與導覽採頭部動作，不做手臂揮手。
- Studio 新增骨架顯示及動作試播。Chat 新增 850 ms 模擬等待以展示思考狀態。
- 未進行瀏覽器視覺驗收；長髮及肩頸權重需實測。

## V0.3 Hotfix01
- 調整雙側前臂及手掌的靜態站姿，局部平滑變形，最大 29 度；原始模型、既有骨架與互動程式保留。
- 尚未進行瀏覽器視覺驗收，需檢查手臂與身體間距及袖口。

## V0.4
- Local multilingual intent router, six quick actions, 11 demo destinations, language persistence and clear history.
- Candidate site paths from local index_cleaned_v7_localization_fix.html; contact/join provisional. No production changes.
- Avatar assets and animation controller unchanged.

## V0.5
Shared loader, Shadow DOM, verified repository route mapping, site language key, local route preview. No deployment.

## V0.5.1
- Integrate six actual website pages; preserve original content and assets.
- Isolate fixed host layer; attach stylesheet listener before insertion.
- Verify all 11 assistant routes and anchors.
