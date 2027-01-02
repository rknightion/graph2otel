# Changelog

## [3.2.7](https://github.com/rknightion/graph2otel/compare/v3.2.6...v3.2.7) (2027-01-02)


### Performance

* **ci:** move full GoReleaser snapshot build off pushes to main ([#1262](https://github.com/rknightion/graph2otel/issues/1262)) ([8ea4c04](https://github.com/rknightion/graph2otel/commit/8ea4c0402f29924c80cd51b04f191ca9300d5cd3))

## [3.2.6](https://github.com/rknightion/graph2otel/compare/v3.2.5...v3.2.6) (2026-12-29)


### Bug Fixes

* **admin:** retain refresh focus and contain narrow-screen charts ([#1240](https://github.com/rknightion/graph2otel/issues/1240)) ([b7ef39a](https://github.com/rknightion/graph2otel/commit/b7ef39a6b9e6199f62eaec97d35c7ddefec2b47f))
* align beta collector mappings with the committed snapshot ([#1241](https://github.com/rknightion/graph2otel/issues/1241)) ([8ab966b](https://github.com/rknightion/graph2otel/commit/8ab966b23f8dc4be541fdc8dff218ae24c9cff90))
* classify missing timestamps and attribute window outcomes consistently ([#1244](https://github.com/rknightion/graph2otel/issues/1244)) ([5903ecf](https://github.com/rknightion/graph2otel/commit/5903ecfdd88636b54da09045b6c275c35880d222))
* support release upload recovery and maintain workflow tool pins ([#1242](https://github.com/rknightion/graph2otel/issues/1242)) ([12d86ca](https://github.com/rknightion/graph2otel/commit/12d86cad13dd51f1361c95c742e264b0af2389b6))

## [3.2.5](https://github.com/rknightion/graph2otel/compare/v3.2.4...v3.2.5) (2026-12-28)


### Bug Fixes

* count distinct Teams calls and versions over the event-time range ([#1218](https://github.com/rknightion/graph2otel/issues/1218)) ([c8a8f0b](https://github.com/rknightion/graph2otel/commit/c8a8f0b87a588133ae214df3b74a426fdb95fa74))

## [3.2.4](https://github.com/rknightion/graph2otel/compare/v3.2.3...v3.2.4) (2026-12-28)


### Bug Fixes

* **api:** reconcile Graph beta collector enums ([#1214](https://github.com/rknightion/graph2otel/issues/1214)) ([68adb2e](https://github.com/rknightion/graph2otel/commit/68adb2eff5600c2ac7857cfea8083e242882b5e8))

## [3.2.3](https://github.com/rknightion/graph2otel/compare/v3.2.2...v3.2.3) (2026-12-27)


### Bug Fixes

* **m365:** preserve audit extended property pair alignment on export ([#1202](https://github.com/rknightion/graph2otel/issues/1202)) ([48fec66](https://github.com/rknightion/graph2otel/commit/48fec66ef5924005889b22cfcb3c59bbd7fafa22))
* **m365:** preserve DLP parallel audit slice alignment on export ([#1206](https://github.com/rknightion/graph2otel/issues/1206)) ([518c772](https://github.com/rknightion/graph2otel/commit/518c77247bf751996e74dea1a16c9766a422f182))

## [3.2.2](https://github.com/rknightion/graph2otel/compare/v3.2.1...v3.2.2) (2026-12-27)


### Bug Fixes

* **m365:** keep audit extended_property_names and extended_property_values index-aligned ([#1195](https://github.com/rknightion/graph2otel/issues/1195)) ([ea2802f](https://github.com/rknightion/graph2otel/commit/ea2802f46e5aec18faf8c368a9b10eb8f3d5f4cc))

## [3.2.1](https://github.com/rknightion/graph2otel/compare/v3.2.0...v3.2.1) (2026-12-27)


### Bug Fixes

* align telemetry transport defaults and endpoint validation ([#1171](https://github.com/rknightion/graph2otel/issues/1171)) ([08ef940](https://github.com/rknightion/graph2otel/commit/08ef940579ea40d47c3dd19344c40044808b5990))
* **intune:** align ManagedDevicesUnionSelect with all 14 fields read by intune.devices ([#1184](https://github.com/rknightion/graph2otel/issues/1184)) ([d8bee33](https://github.com/rknightion/graph2otel/commit/d8bee33c01818921b29ea6c6c54ab3cd43d51671))
* **livecontract:** align managedDevices and signIns manifest UsedBy names and field coverage ([#1178](https://github.com/rknightion/graph2otel/issues/1178)) ([4baa574](https://github.com/rknightion/graph2otel/commit/4baa5740a87afeddc040b6262f05432f38387fc9))


### Refactoring

* **m365:** share classic audit record mapper across activity and unified_audit transports ([#1182](https://github.com/rknightion/graph2otel/issues/1182)) ([f7f5897](https://github.com/rknightion/graph2otel/commit/f7f5897ea21dc6033cc3bdb8c9fc6bc7100cd73a))

## [3.2.0](https://github.com/rknightion/graph2otel/compare/v3.1.0...v3.2.0) (2026-12-25)


### Features

* **admin:** show full collector overrides, global series limit, and Event Hub presence on Config tab ([#1163](https://github.com/rknightion/graph2otel/issues/1163)) ([a612b31](https://github.com/rknightion/graph2otel/commit/a612b31a47863a3525e7de90fc89835c8a83e730))


### Bug Fixes

* **graphclient:** pace reporting limiter at burst 1 and remove double 429 backoff ([#1167](https://github.com/rknightion/graph2otel/issues/1167)) ([656d2d4](https://github.com/rknightion/graph2otel/commit/656d2d4228875ae5f9826ff5881b12c8f6cf91af))


### Refactoring

* **collectors:** share BoolFloat64, TruncateSlice, and SetCappedStrs helpers ([#1164](https://github.com/rknightion/graph2otel/issues/1164)) ([2383344](https://github.com/rknightion/graph2otel/commit/2383344c8680386e074e2a36bf6ce965a4c48c7d))
* remove unused production helpers and migrate tests ([#1165](https://github.com/rknightion/graph2otel/issues/1165)) ([09adfbe](https://github.com/rknightion/graph2otel/commit/09adfbe1631f422c24bdafd9dc86a3aa7fdbae6e))

## [3.1.0](https://github.com/rknightion/graph2otel/compare/v3.0.4...v3.1.0) (2026-12-24)


### Features

* **admin:** add polite ARIA live announcer and DOM morphing ([#1128](https://github.com/rknightion/graph2otel/issues/1128)) ([5fd8038](https://github.com/rknightion/graph2otel/commit/5fd8038d9f0b2ff409b64d0b9d3f4a251406949e))
* **admin:** add text alternatives to charts and trend sparklines ([#1154](https://github.com/rknightion/graph2otel/issues/1154)) ([4f8a324](https://github.com/rknightion/graph2otel/commit/4f8a32443725cfb61bbe91bcc3818b216090adc9))
* **admin:** make chart tooltips keyboard and touch accessible and show readiness reason ([#1143](https://github.com/rknightion/graph2otel/issues/1143)) ([5305864](https://github.com/rknightion/graph2otel/commit/5305864b92cbcc234aea06f4d5eded67672f776e))
* **config:** add opt-in overlap setting for sign-in and directory-audit collectors ([#1142](https://github.com/rknightion/graph2otel/issues/1142)) ([bc76e1d](https://github.com/rknightion/graph2otel/commit/bc76e1defa0f52e94fc62ad3255d02a13ff1dcf7))


### Bug Fixes

* **admin:** add persistent visible label for collector filter ([#1159](https://github.com/rknightion/graph2otel/issues/1159)) ([724243b](https://github.com/rknightion/graph2otel/commit/724243bf517c887da5d88a4ba7979c565950b7cf))
* **admin:** add semantic headings, table region names, dl config list, and skip link ([#1141](https://github.com/rknightion/graph2otel/issues/1141)) ([fe5cf32](https://github.com/rknightion/graph2otel/commit/fe5cf32b94f99ae649df9e5ca47f56bfbdbc2498))
* **admin:** differentiate outcome ticks by height and add throttle headroom glyphs ([#1155](https://github.com/rknightion/graph2otel/issues/1155)) ([0ae0c80](https://github.com/rknightion/graph2otel/commit/0ae0c8043e83f8c0fb5e5b06e0f6c884e836e2a4))
* **admin:** exclude outcome counts and placeholders from filter and show missing capabilities ([#1157](https://github.com/rknightion/graph2otel/issues/1157)) ([e28091d](https://github.com/rknightion/graph2otel/commit/e28091dc3195a3cb28aa881b9af4a45227013e65))
* **admin:** fix button, theme toggle, tab badge, and legend ARIA semantics ([#1147](https://github.com/rknightion/graph2otel/issues/1147)) ([5de2e5b](https://github.com/rknightion/graph2otel/commit/5de2e5bd33002ef98d864c45e6af4646ce842941))
* **admin:** format console cost, bytes, durations, and state labels ([#1158](https://github.com/rknightion/graph2otel/issues/1158)) ([4f720a5](https://github.com/rknightion/graph2otel/commit/4f720a5f8b68eb171f3b638e348124a72ca3942c))
* **admin:** refresh cardinality view, collector metadata, and header uptime live ([#1138](https://github.com/rknightion/graph2otel/issues/1138)) ([44f3d0d](https://github.com/rknightion/graph2otel/commit/44f3d0d8d2814227ee08209263c034978acff4d5))
* **admin:** show empty state when no throttle buckets are active ([#1156](https://github.com/rknightion/graph2otel/issues/1156)) ([def16a3](https://github.com/rknightion/graph2otel/commit/def16a3394ee47954a92a8c0c92546280db8f578))
* **admin:** show in-flight busy state, sanitized stale reason, and paused refresh age ([#1151](https://github.com/rknightion/graph2otel/issues/1151)) ([597c31c](https://github.com/rknightion/graph2otel/commit/597c31cc01b82ff1898dc85f9a2e159f010843a0))
* **autopilot:** defer emitted outcome accounting until device walk succeeds ([#1149](https://github.com/rknightion/graph2otel/issues/1149)) ([c624b57](https://github.com/rknightion/graph2otel/commit/c624b57050aeecb416979a913442140bacbe02e3))
* **blobpipeline:** process newest blobs first and bound deriving ticks ([#1130](https://github.com/rknightion/graph2otel/issues/1130)) ([cda53da](https://github.com/rknightion/graph2otel/commit/cda53da69be9053e18c9c6ca4b7ddee62813d7f7))
* **ci:** re-vendor OTLP HTTP forks and wire fork and justfile checks ([#1124](https://github.com/rknightion/graph2otel/issues/1124)) ([afcb61f](https://github.com/rknightion/graph2otel/commit/afcb61f946aa3a01a1fed42edde422083101de2b))
* **collectors:** do not fail collector tick on skipped malformed rows ([#1131](https://github.com/rknightion/graph2otel/issues/1131)) ([509ad8c](https://github.com/rknightion/graph2otel/commit/509ad8cd80a625c67019808c098bf23f0ba6d67e))
* **config:** validate OTLP endpoint and Grafana Cloud pairing eagerly ([#1129](https://github.com/rknightion/graph2otel/issues/1129)) ([e2c1621](https://github.com/rknightion/graph2otel/commit/e2c16211654e6f9441c473899da3734db64db974))
* **grafana:** remove dead issue numbers from dashboards, alerts, and preflight ([#1150](https://github.com/rknightion/graph2otel/issues/1150)) ([6243e59](https://github.com/rknightion/graph2otel/commit/6243e59569856979fe82ebf730b729abf5ff4a20))


### Performance

* **collectors:** stream tenant-sized Graph lists with WalkValues ([#1135](https://github.com/rknightion/graph2otel/issues/1135)) ([177758d](https://github.com/rknightion/graph2otel/commit/177758d3be3a946030bac6ff81748df3f29c9e69))
* **teams:** fetch per-team details in bounded chunks with Teams rate limiter ([#1136](https://github.com/rknightion/graph2otel/issues/1136)) ([deb018e](https://github.com/rknightion/graph2otel/commit/deb018e1ef5937e50cc91142ea9dfd80f2b89cb1))


### Refactoring

* **adminhttp:** share HTTP transport, retry, and rate limiting across API clients ([#1134](https://github.com/rknightion/graph2otel/issues/1134)) ([49e5a47](https://github.com/rknightion/graph2otel/commit/49e5a47751089aa91a06cac6146732d966349cc2))
* **collector:** remove unused no-op tracing plumbing from scheduler ([#1133](https://github.com/rknightion/graph2otel/issues/1133)) ([6ded58f](https://github.com/rknightion/graph2otel/commit/6ded58f052eb769080926feb5654ce0df28900e2))
* **collectors:** share OrUnknown, strconv.FormatBool, and blobpipeline.TenantPrefix ([#1148](https://github.com/rknightion/graph2otel/issues/1148)) ([a969d1d](https://github.com/rknightion/graph2otel/commit/a969d1d88e0fed011de3d34a95bb8a5b6a20980c))
* **collectors:** share untyped JSON map extraction helpers ([#1139](https://github.com/rknightion/graph2otel/issues/1139)) ([9ca77a0](https://github.com/rknightion/graph2otel/commit/9ca77a065908bb33f0226f0caee4664a9f4f79c0))
* **graphclient:** share HTTP status error classifier across collectors ([#1144](https://github.com/rknightion/graph2otel/issues/1144)) ([f1f36c4](https://github.com/rknightion/graph2otel/commit/f1f36c4c65c5c4e1be6946f5d99530af598ede85))

## [3.0.4](https://github.com/rknightion/graph2otel/compare/v3.0.3...v3.0.4) (2026-12-24)


### Bug Fixes

* **collector:** count returned leaf errors and non-fatal subrequest errors in shared error counter ([#1113](https://github.com/rknightion/graph2otel/issues/1113)) ([5266a14](https://github.com/rknightion/graph2otel/commit/5266a144c10bc47880cc841cd3fb83f363a3a6b4))
* **dashboards:** bound Teams UPN charts and scope app observations table ([#1117](https://github.com/rknightion/graph2otel/issues/1117)) ([a9f64b7](https://github.com/rknightion/graph2otel/commit/a9f64b76ca7e124edbde1d5953f50022d3fdd89d))

## [3.0.3](https://github.com/rknightion/graph2otel/compare/v3.0.2...v3.0.3) (2026-12-23)


### Bug Fixes

* **admin:** freeze paused updates and discard obsolete results ([#1090](https://github.com/rknightion/graph2otel/issues/1090)) ([49a6e7c](https://github.com/rknightion/graph2otel/commit/49a6e7caf827d7497740addbd9fc15938c6bea0d))
* **cli:** reject unexpected positional arguments ([#1104](https://github.com/rknightion/graph2otel/issues/1104)) ([f3bc203](https://github.com/rknightion/graph2otel/commit/f3bc203ffc16f1abe8deb8d03fad2fa0437e611b))
* **m365.storage:** infer concealment from available rows ([#1091](https://github.com/rknightion/graph2otel/issues/1091)) ([09ab7ad](https://github.com/rknightion/graph2otel/commit/09ab7ada5b2e3c23c7fe4c1239d2c1b3e8ce4e58))


### Refactoring

* **admin:** reuse tenant row counts in fallback status ([#1095](https://github.com/rknightion/graph2otel/issues/1095)) ([edfae57](https://github.com/rknightion/graph2otel/commit/edfae5796bde226e9a1a00d6705ee81196b9c9bf))
* **cli:** resolve tenant configuration with one lookup ([#1099](https://github.com/rknightion/graph2otel/issues/1099)) ([294d5fa](https://github.com/rknightion/graph2otel/commit/294d5faf83bd8562955514f0f17aff422d010d16))
* **cli:** share the availability census ([#1103](https://github.com/rknightion/graph2otel/issues/1103)) ([621cee2](https://github.com/rknightion/graph2otel/commit/621cee20ac767ed08084beec158bdec9a2fef2b9))
* **defender:** share optional summary gauge mapping ([#1106](https://github.com/rknightion/graph2otel/issues/1106)) ([440d012](https://github.com/rknightion/graph2otel/commit/440d0125e31333f1ec09ed97dae9db9230c272c9))
* **entra:** share bounded slice truncation ([#1107](https://github.com/rknightion/graph2otel/issues/1107)) ([4b93cc5](https://github.com/rknightion/graph2otel/commit/4b93cc55c458e8fe8e315eeddcaffff6ee7840e3))
* **entra:** share risk detection additional info decoding ([#1092](https://github.com/rknightion/graph2otel/issues/1092)) ([4e4d585](https://github.com/rknightion/graph2otel/commit/4e4d585f4a178424bb1cade694079bc991d118d1))
* **intune:** share standard export failure logging ([#1098](https://github.com/rknightion/graph2otel/issues/1098)) ([00a5714](https://github.com/rknightion/graph2otel/commit/00a5714df100ace3bf4e72c2ec1c876ffc428658))
* **m365:** share usage report CSV reader ([#1097](https://github.com/rknightion/graph2otel/issues/1097)) ([268eb8b](https://github.com/rknightion/graph2otel/commit/268eb8ba659b36af6fd6155bd12e94c51bf293f1))
* **telemetry:** share event time metric attribution ([#1096](https://github.com/rknightion/graph2otel/issues/1096)) ([92e893e](https://github.com/rknightion/graph2otel/commit/92e893e6e9b226afa2a27972f646d81d74686d67))

## [3.0.2](https://github.com/rknightion/graph2otel/compare/v3.0.1...v3.0.2) (2026-12-23)


### Bug Fixes

* **graphactivity:** read durationMs as 100 ns ticks and log opt-in skips ([#1087](https://github.com/rknightion/graph2otel/issues/1087)) ([98d2b88](https://github.com/rknightion/graph2otel/commit/98d2b880db0cf789506185ef299ae3168ed276fb))

## [3.0.1](https://github.com/rknightion/graph2otel/compare/v3.0.0...v3.0.1) (2026-12-23)


### Bug Fixes

* **dashboards:** read the graph activity histograms the way they are stored ([#1085](https://github.com/rknightion/graph2otel/issues/1085)) ([ac98f74](https://github.com/rknightion/graph2otel/commit/ac98f74a37e87dd12933ccdec63d76e194920564))
* **grafana:** write Prometheus label names in generated PromQL ([#1081](https://github.com/rknightion/graph2otel/issues/1081)) ([73798fb](https://github.com/rknightion/graph2otel/commit/73798fb3259c48afb95e851bd57a13de32ce0100))
* **purview:** stop running retention_labels by default ([#1086](https://github.com/rknightion/graph2otel/issues/1086)) ([d4a3f60](https://github.com/rknightion/graph2otel/commit/d4a3f6070842acad4394429103655df6d5c04916))

## [3.0.0](https://github.com/rknightion/graph2otel/compare/v2.5.1...v3.0.0) (2026-12-23)


### ⚠ BREAKING CHANGES

* take the exporter's shared names from the Weaver registry ([#1069](https://github.com/rknightion/graph2otel/issues/1069))

### Features

* take the exporter's shared names from the Weaver registry ([#1069](https://github.com/rknightion/graph2otel/issues/1069)) ([c5efa3e](https://github.com/rknightion/graph2otel/commit/c5efa3e8666da84de62be2e97a609fbf8ac71918))


### Bug Fixes

* **deps:** update module github.com/oschwald/maxminddb-golang/v2 to v2.10.1 ([#1056](https://github.com/rknightion/graph2otel/issues/1056)) ([eea13ba](https://github.com/rknightion/graph2otel/commit/eea13baaf13804801bafca5728f548558e28620d))

## [2.5.1](https://github.com/rknightion/graph2otel/compare/v2.5.0...v2.5.1) (2026-12-21)


### Bug Fixes

* **deps:** update module github.com/go-viper/mapstructure/v2 to v2.6.0 ([#1009](https://github.com/rknightion/graph2otel/issues/1009)) ([04af189](https://github.com/rknightion/graph2otel/commit/04af1891ed6a23e307f7b09d65a08d4b5b635609))
* **deps:** update module github.com/microsoftgraph/msgraph-sdk-go to v1.109.0 ([#981](https://github.com/rknightion/graph2otel/issues/981)) ([1abd1ac](https://github.com/rknightion/graph2otel/commit/1abd1ac7ce023fe4afcc2d7d146ae6a3de8a285b))
* tighten outbound HTTP handling for export downloads and API clients ([#1046](https://github.com/rknightion/graph2otel/issues/1046)) ([7e0d858](https://github.com/rknightion/graph2otel/commit/7e0d858c256ea6094c8549875d81d37e0730450f))

## [2.5.0](https://github.com/rknightion/graph2otel/compare/v2.4.0...v2.5.0) (2026-12-13)


### Features

* **ui:** bring Orbit to the embedded administration console ([#960](https://github.com/rknightion/graph2otel/issues/960)) ([0e6aab0](https://github.com/rknightion/graph2otel/commit/0e6aab09e84d695e3bce0fee7752842e06164094))


### Bug Fixes

* **deps:** update module github.com/oschwald/maxminddb-golang/v2 to v2.10.0 ([#956](https://github.com/rknightion/graph2otel/issues/956)) ([736b89c](https://github.com/rknightion/graph2otel/commit/736b89c8d1c86007986c6aefd144e49fb9bdbcb8))
* **deps:** update module google.golang.org/grpc to v1.86.0 ([#946](https://github.com/rknightion/graph2otel/issues/946)) ([c98bdf2](https://github.com/rknightion/graph2otel/commit/c98bdf29eee97cb96cc06074f2796c95e32772dc))

## [2.4.0](https://github.com/rknightion/graph2otel/compare/v2.3.0...v2.4.0) (2026-12-10)


### Features

* **ingest:** consume Azure Event Hubs diagnostics ([#881](https://github.com/rknightion/graph2otel/issues/881)) ([b9e1f68](https://github.com/rknightion/graph2otel/commit/b9e1f68d87253bbce7cf0fb8965a54faf651fd34))


### Bug Fixes

* **checkpoint:** compact exact seen IDs for Graph log polls ([#872](https://github.com/rknightion/graph2otel/issues/872)) ([591e603](https://github.com/rknightion/graph2otel/commit/591e603ba1529b39c9353a1acd4f7438a0f46940))
* **collectors:** stream tenant-sized inventory pages ([#870](https://github.com/rknightion/graph2otel/issues/870)) ([0f34a35](https://github.com/rknightion/graph2otel/commit/0f34a351754579a14f903a71b63c2c664ba4130f))
* **deps:** build with Go 1.27.5 for GO-2026-7052/7051/7038 ([#945](https://github.com/rknightion/graph2otel/issues/945)) ([c4cb6a0](https://github.com/rknightion/graph2otel/commit/c4cb6a08ab9cb7e3063c4d880df9b13f59a5b186))
* **deps:** update dependency ty to v1.3.0 ([#916](https://github.com/rknightion/graph2otel/issues/916)) ([d0bd779](https://github.com/rknightion/graph2otel/commit/d0bd779e26722ccd4c118b8a3f4ff23bc5a24ea7))
* **deps:** update module github.com/azure/azure-sdk-for-go/sdk/azcore to v1.24.1 ([#915](https://github.com/rknightion/graph2otel/issues/915)) ([60ce776](https://github.com/rknightion/graph2otel/commit/60ce77600b0c5990285781b76c1fc792e48f6ff2))
* **deps:** update module github.com/azure/azure-sdk-for-go/sdk/storage/azblob to v1.8.4 ([#805](https://github.com/rknightion/graph2otel/issues/805)) ([afaab92](https://github.com/rknightion/graph2otel/commit/afaab92ecf86bd479cf839737d421774aad9304c))
* **deps:** update module github.com/microsoft/kiota-http-go to v1.7.2 ([#918](https://github.com/rknightion/graph2otel/issues/918)) ([eeec159](https://github.com/rknightion/graph2otel/commit/eeec159cb339941a3f7979d5d836acde9839067e))
* **deps:** update module github.com/microsoftgraph/msgraph-sdk-go to v1.108.0 ([#827](https://github.com/rknightion/graph2otel/issues/827)) ([0372e1a](https://github.com/rknightion/graph2otel/commit/0372e1a92015371cb574705b8d1052b5d8b2488c))
* **deps:** update module go.opentelemetry.io/otel/exporters/stdout/stdoutlog to v1 ([#903](https://github.com/rknightion/graph2otel/issues/903)) ([32a1e7a](https://github.com/rknightion/graph2otel/commit/32a1e7a29376cc70ca1d5aedcf3d63c3137e01b2))
* **deps:** update module go.opentelemetry.io/proto/otlp to v1.12.0 ([#930](https://github.com/rknightion/graph2otel/issues/930)) ([83a27b2](https://github.com/rknightion/graph2otel/commit/83a27b274acf6b8777079da245c48753b7134266))
* **deps:** update module golang.org/x/net to v0.64.0 ([#922](https://github.com/rknightion/graph2otel/issues/922)) ([35408cd](https://github.com/rknightion/graph2otel/commit/35408cd943d1a19fe06b7b184d5f740bc775b0a3))
* **deps:** update module golang.org/x/net to v0.65.0 ([#926](https://github.com/rknightion/graph2otel/issues/926)) ([5a927d4](https://github.com/rknightion/graph2otel/commit/5a927d4bf2413dcf53f14cca869e874736aa7f6d))
* **deps:** update module google.golang.org/grpc to v1.85.1 ([#924](https://github.com/rknightion/graph2otel/issues/924)) ([58427c8](https://github.com/rknightion/graph2otel/commit/58427c83f47b2e7db102442cdb4007ea6328e4f7))
* **deps:** update opentelemetry ([#839](https://github.com/rknightion/graph2otel/issues/839)) ([3b31c28](https://github.com/rknightion/graph2otel/commit/3b31c28c69478c8edde71af6ef5be161fec68cf5))
* **exportjob:** stream Intune reports and bound decompression ([#871](https://github.com/rknightion/graph2otel/issues/871)) ([fff3b67](https://github.com/rknightion/graph2otel/commit/fff3b6713abb6de2dd31432e733083071b70643e))
* **intune:** retry throttled hardware inventory reads ([#869](https://github.com/rknightion/graph2otel/issues/869)) ([ed9f7fe](https://github.com/rknightion/graph2otel/commit/ed9f7fef1a4d0ef9b14656bb38e6c2d64031e981))
* **logpipeline:** resume oversized windows in smaller slices ([#864](https://github.com/rknightion/graph2otel/issues/864)) ([01447da](https://github.com/rknightion/graph2otel/commit/01447dad4ef8d7f48a7163083cdc53c0e56c394c))
* send text/plain for $count in the live contract suite ([#904](https://github.com/rknightion/graph2otel/issues/904)) ([93c1f25](https://github.com/rknightion/graph2otel/commit/93c1f25249afacb43e6206df33e7bea43b82f5f4))
* **telemetry:** back-pressure the bounded OTLP log queue ([#877](https://github.com/rknightion/graph2otel/issues/877)) ([1a92b64](https://github.com/rknightion/graph2otel/commit/1a92b64671ebdd5cdf0546806afbfad1069dbb26))

## [2.3.0](https://github.com/rknightion/graph2otel/compare/v2.2.0...v2.3.0) (2026-11-26)


### Features

* **admin:** restyle the embedded console onto design system v2 ([#781](https://github.com/rknightion/graph2otel/issues/781)) ([ef7d8ef](https://github.com/rknightion/graph2otel/commit/ef7d8ef1da4c5a0746c6222471fdadacfc60fb36))
* map Teams meeting, call, app and join detail on m365.audit ([#779](https://github.com/rknightion/graph2otel/issues/779)) ([1823f4d](https://github.com/rknightion/graph2otel/commit/1823f4dbfd04ef10ec6e55842a9c452b891afa42))


### Bug Fixes

* **deps:** update module github.com/microsoft/kiota-http-go to v1.7.1 ([#788](https://github.com/rknightion/graph2otel/issues/788)) ([683c44b](https://github.com/rknightion/graph2otel/commit/683c44b961c4830dec371eb64720a244747fd29f))
* publish the export throttle exhausted counter at 0 so a repeat after a restart fires ([#780](https://github.com/rknightion/graph2otel/issues/780)) ([e0fd5b9](https://github.com/rknightion/graph2otel/commit/e0fd5b90cf7d7dccc8eb03871c19f29b757a8bdc))

## [2.2.0](https://github.com/rknightion/graph2otel/compare/v2.1.1...v2.2.0) (2026-11-26)


### Features

* add opt-in teams call record notifications ([#693](https://github.com/rknightion/graph2otel/issues/693)) ([9e6167f](https://github.com/rknightion/graph2otel/commit/9e6167f1f74b288ae85ab7439671af8b1879a0dd))
* add opt-in teams voice app analytics ([#686](https://github.com/rknightion/graph2otel/issues/686)) ([6026306](https://github.com/rknightion/graph2otel/commit/602630682e2643979c9a8a399de79c34d3ee5a79))
* add paused teams alert rules ([#700](https://github.com/rknightion/graph2otel/issues/700)) ([352a358](https://github.com/rknightion/graph2otel/commit/352a35809089be384f5a359837ccb3cbc2d7c7f8))
* add Teams dashboard configuration and topology tables ([#768](https://github.com/rknightion/graph2otel/issues/768)) ([296b427](https://github.com/rknightion/graph2otel/commit/296b4279b1ecc3574a16ad4e308bf9222213efe0))
* add the opt-in teams_admin transport for Teams admin configuration ([#728](https://github.com/rknightion/graph2otel/issues/728)) ([ed33636](https://github.com/rknightion/graph2otel/commit/ed3363633728ac206ce4d881f123e576d0af48ac))
* add the teams_admin configuration collectors for attendants, queues, topology and gateways ([#733](https://github.com/rknightion/graph2otel/issues/733)) ([a1c94a6](https://github.com/rknightion/graph2otel/commit/a1c94a65f8eb1c6b5493d992f992efa81b2ee73c))
* certify completed Teams Phone inventory polls ([#734](https://github.com/rknightion/graph2otel/issues/734)) ([8bb22df](https://github.com/rknightion/graph2otel/commit/8bb22df0e4f28176aa2e220c4ca12c949d71eb50))
* classify teams stream and call quality ([#687](https://github.com/rknightion/graph2otel/issues/687)) ([2a61dfe](https://github.com/rknightion/graph2otel/commit/2a61dfe651d104af297bb9b5a194e62e513f3fbd))
* clean up the graph2otel Teams dashboard layout and tables ([#767](https://github.com/rknightion/graph2otel/issues/767)) ([b1cd921](https://github.com/rknightion/graph2otel/commit/b1cd921fee36b8231f2c6d404aafaf34eef90041))
* collect opt-in Teams SIP device health from Graph ([#742](https://github.com/rknightion/graph2otel/issues/742)) ([87da395](https://github.com/rknightion/graph2otel/commit/87da395271825dee5d5f63a138094013312999fb))
* collect teams phone inventory ([#695](https://github.com/rknightion/graph2otel/issues/695)) ([d459f28](https://github.com/rknightion/graph2otel/commit/d459f28edc57a441e82e63d8f2b6fc3dcdb32f81))
* collect teams pstn and direct routing calls ([#682](https://github.com/rknightion/graph2otel/issues/682)) ([1a1a90b](https://github.com/rknightion/graph2otel/commit/1a1a90b22ed8407aee9e158ed4a829b6470645e7))
* collect teams usage reports ([#689](https://github.com/rknightion/graph2otel/issues/689)) ([a0b17b8](https://github.com/rknightion/graph2otel/commit/a0b17b8dd253815ddfe82b8f88ca2d5960b3af05))
* collect versioned teams call records ([#685](https://github.com/rknightion/graph2otel/issues/685)) ([c672bfb](https://github.com/rknightion/graph2otel/commit/c672bfbebb8687a626ebe3856db8d788ea751246))
* distinguish Teams observations from distinct entities ([#757](https://github.com/rknightion/graph2otel/issues/757)) ([60eded3](https://github.com/rknightion/graph2otel/commit/60eded386c0eca7388fdc40ccdd7b4f993dbd0ce))
* emit confirmed teams incident resolutions ([#681](https://github.com/rknightion/graph2otel/issues/681)) ([b8905e4](https://github.com/rknightion/graph2otel/commit/b8905e4a4c6e608ff4665c3216d2d7365f4d95f8))
* enrich Teams streams and make user evidence discoverable ([#714](https://github.com/rknightion/graph2otel/issues/714)) ([87c82e1](https://github.com/rknightion/graph2otel/commit/87c82e1c3bad1b6d89d7166ae89b107d8d8f7ea7))
* enrich teams streams with offline geoip ([#690](https://github.com/rknightion/graph2otel/issues/690)) ([7d3b594](https://github.com/rknightion/graph2otel/commit/7d3b594592db3343f507e690533dfe7f1a570960))
* export bounded teams call quality metrics ([#692](https://github.com/rknightion/graph2otel/issues/692)) ([b54d430](https://github.com/rknightion/graph2otel/commit/b54d4300e2ecef2dcf3b0770beb8d911c5ac2c9e))
* export Teams call participant rosters by version ([#717](https://github.com/rknightion/graph2otel/issues/717)) ([67cfb07](https://github.com/rknightion/graph2otel/commit/67cfb07343977d887cc992b09f937a955933916f))
* extend teams dashboard with quality, voice app, inventory and usage tabs ([#703](https://github.com/rknightion/graph2otel/issues/703)) ([6c0509d](https://github.com/rknightion/graph2otel/commit/6c0509d56257e9de6c58e637c52fdf4e6a9f5002))
* filter activity audit records by type ([#683](https://github.com/rknightion/graph2otel/issues/683)) ([6db3c50](https://github.com/rknightion/graph2otel/commit/6db3c501bdca4cf176f36a5b3da56213d73d9c21))
* format the Teams dashboard health and call detail tables ([#766](https://github.com/rknightion/graph2otel/issues/766)) ([cd49ece](https://github.com/rknightion/graph2otel/commit/cd49ece31b2609a7680311cb7881caa4a911d54f))
* format the Teams dashboard voice tab tables ([#765](https://github.com/rknightion/graph2otel/issues/765)) ([4943b0b](https://github.com/rknightion/graph2otel/commit/4943b0bf4118bb0460fac02ddebbbda3c040806b))
* generate a separate teams dashboard ([#698](https://github.com/rknightion/graph2otel/issues/698)) ([48993c6](https://github.com/rknightion/graph2otel/commit/48993c67c55bfdcb0305b1b5d5686ded79de152e))
* link Teams dashboard evidence and shared scope ([#755](https://github.com/rknightion/graph2otel/issues/755)) ([e20ab9e](https://github.com/rknightion/graph2otel/commit/e20ab9e0f440079374e54e7a1d5fd0e8dc4e4fb1))
* move the Teams stale and incident alerts onto native metrics ([#762](https://github.com/rknightion/graph2otel/issues/762)) ([a63a2a2](https://github.com/rknightion/graph2otel/commit/a63a2a221e35627f24b6e6bf91b1de3ac808a05c))
* open Teams investigation pivots and show versioned rosters ([#730](https://github.com/rknightion/graph2otel/issues/730)) ([9c36f81](https://github.com/rknightion/graph2otel/commit/9c36f8180defcb7669f77012b10e1e060a66196e))
* opt in to the seven Teams alerts per stack ([#753](https://github.com/rknightion/graph2otel/issues/753)) ([9fee89a](https://github.com/rknightion/graph2otel/commit/9fee89a50aea73d5b5dae82d7bf0c9bd546b1f81))
* poll teams pstn, direct routing and voice app analytics every 5 minutes ([#707](https://github.com/rknightion/graph2otel/issues/707)) ([5e3f10f](https://github.com/rknightion/graph2otel/commit/5e3f10ff41dd139027ca62ff0f5146134705ad00))
* prepare per-tenant teams site enrichment ([#680](https://github.com/rknightion/graph2otel/issues/680)) ([ceef12d](https://github.com/rknightion/graph2otel/commit/ceef12dd377c59ca370e1cce73a84e8014ad5a5e))
* preserve observed Teams audit team, channel and member detail ([#715](https://github.com/rknightion/graph2otel/issues/715)) ([31ee8cd](https://github.com/rknightion/graph2otel/commit/31ee8cd2a84c04da5c2d534e8906665c7a4ee24e))
* preserve observed Teams Phone policies and number assignments ([#732](https://github.com/rknightion/graph2otel/issues/732)) ([253c4d8](https://github.com/rknightion/graph2otel/commit/253c4d8a29cb1a9f4109eeb433315747cf3ec807))
* recognise Teams data streams as non-audio ([#750](https://github.com/rknightion/graph2otel/issues/750)) ([bb3100c](https://github.com/rknightion/graph2otel/commit/bb3100c7ef2af563fb28d45e8e7c8b1c2b8a25b2))
* redesign the teams dashboard overview, calls and call detail (phase 1) ([#761](https://github.com/rknightion/graph2otel/issues/761)) ([3ae532a](https://github.com/rknightion/graph2otel/commit/3ae532aa2a99ca0ceee372eabf6d424e70082e26))
* redesign the Teams dashboard users tab ([#764](https://github.com/rknightion/graph2otel/issues/764)) ([079e6a0](https://github.com/rknightion/graph2otel/commit/079e6a0ca5072421a46348932427118dcaea196c))
* redesign the Teams sites tab (phase 2a) ([#763](https://github.com/rknightion/graph2otel/issues/763)) ([6e78a3b](https://github.com/rknightion/graph2otel/commit/6e78a3bce7d246960663d0338160c2e3dc17efb5))
* select collector profiles per tenant ([#679](https://github.com/rknightion/graph2otel/issues/679)) ([35e9303](https://github.com/rknightion/graph2otel/commit/35e9303adb46bc4ff7be651a3904fafe5a17ac05))
* show latest observed Teams apps by team ([#748](https://github.com/rknightion/graph2otel/issues/748)) ([36fec81](https://github.com/rknightion/graph2otel/commit/36fec811dc137f84924716da4232ab6ea3dc0134))
* show Teams Usage source dates and concealment coverage ([#737](https://github.com/rknightion/graph2otel/issues/737)) ([b1a00c7](https://github.com/rknightion/graph2otel/commit/b1a00c71ce4c35b0f23fe46c7984fbc9ee68ed46))


### Bug Fixes

* capture complete Docker smoke logs ([#583](https://github.com/rknightion/graph2otel/issues/583)) ([a174826](https://github.com/rknightion/graph2otel/commit/a174826b3b5eb6c38d8cbac455a1d694fd877cb2))
* **chart:** regenerate the chart README so helm-docs-check passes ([#554](https://github.com/rknightion/graph2otel/issues/554)) ([bd8c9f0](https://github.com/rknightion/graph2otel/commit/bd8c9f0492336cd529f4f387f1d169e65b752890))
* **deps:** build with Go 1.27.4 ([#578](https://github.com/rknightion/graph2otel/issues/578)) ([cc63629](https://github.com/rknightion/graph2otel/commit/cc63629cab91166e749fb9058ba872e40f542b08))
* **deps:** update azure-sdk-for-go monorepo ([#604](https://github.com/rknightion/graph2otel/issues/604)) ([7e03fe7](https://github.com/rknightion/graph2otel/commit/7e03fe7c90a1926ba7a5e70e74008ba741abf916))
* **deps:** update module github.com/grafana/pyroscope-go to v1.5.0 ([#606](https://github.com/rknightion/graph2otel/issues/606)) ([ac11a13](https://github.com/rknightion/graph2otel/commit/ac11a13f2ddbaabe39679bf7d0ae0ab958c7ca23))
* **deps:** update module github.com/microsoft/kiota-http-go to v1.7.0 ([#607](https://github.com/rknightion/graph2otel/issues/607)) ([0a3fadb](https://github.com/rknightion/graph2otel/commit/0a3fadb51cde32d5a4b95163ce2738f51d5da5f5))
* **deps:** update module github.com/microsoftgraph/msgraph-sdk-go to v1.106.0 ([#608](https://github.com/rknightion/graph2otel/issues/608)) ([92808d4](https://github.com/rknightion/graph2otel/commit/92808d4bf0c4f613ef38db08ad6d31bd59fac591))
* **deps:** update module github.com/microsoftgraph/msgraph-sdk-go to v1.107.0 ([#622](https://github.com/rknightion/graph2otel/issues/622)) ([003f10f](https://github.com/rknightion/graph2otel/commit/003f10f57673559d49347a1e495779d4ba962029))
* **deps:** update module github.com/oschwald/maxminddb-golang/v2 to v2.9.1 ([#691](https://github.com/rknightion/graph2otel/issues/691)) ([41c845e](https://github.com/rknightion/graph2otel/commit/41c845e200a16dc6c9f03603148a54c2ddf7435b))
* **deps:** update module go.yaml.in/yaml/v3 to v3.0.6 ([#552](https://github.com/rknightion/graph2otel/issues/552)) ([6eeb790](https://github.com/rknightion/graph2otel/commit/6eeb7909af2add976c636446b1b4281b5363b84e))
* **deps:** update module go.yaml.in/yaml/v3 to v4 ([#609](https://github.com/rknightion/graph2otel/issues/609)) ([315f093](https://github.com/rknightion/graph2otel/commit/315f0936da83e29582ce6cfa03796be916b5a199))
* **deps:** update module golang.org/x/net to v0.63.0 ([#694](https://github.com/rknightion/graph2otel/issues/694)) ([9b130d9](https://github.com/rknightion/graph2otel/commit/9b130d9bc289e32af4af86dba8ffbb7af572fa87))
* **deps:** update the networking dependency in release binaries ([#586](https://github.com/rknightion/graph2otel/issues/586)) ([a930f3d](https://github.com/rknightion/graph2otel/commit/a930f3d62be60e2b16fb02e755b74ca55259ee7d))
* distinguish Teams event counts from collection estimates ([#716](https://github.com/rknightion/graph2otel/issues/716)) ([d6c122d](https://github.com/rknightion/graph2otel/commit/d6c122d55a2bf3a8b833e516b6ae682b2e796b3f))
* keep failed direct routing calls by falling back to invite and failure times ([#705](https://github.com/rknightion/graph2otel/issues/705)) ([fcd803f](https://github.com/rknightion/graph2otel/commit/fcd803f4aa237305e00ca53d9118c2deffcf1a76))
* make Teams call investigation show verdict evidence and coverage ([#727](https://github.com/rknightion/graph2otel/issues/727)) ([eee7027](https://github.com/rknightion/graph2otel/commit/eee7027206ccd8b8e49312a5838bbbf16c0396c2))
* make Teams site and call discovery scope explicit ([#735](https://github.com/rknightion/graph2otel/issues/735)) ([ef77636](https://github.com/rknightion/graph2otel/commit/ef77636113ff366b7a7fe0bcdf7f72db7559e72c))
* make the teams dashboard read correctly on sparse call data and add parity panels ([#706](https://github.com/rknightion/graph2otel/issues/706)) ([4ce6105](https://github.com/rknightion/graph2otel/commit/4ce61050521491805326f172445bf1d095a72c51))
* map Teams browser endpoints to sites by public reflexive IP ([#731](https://github.com/rknightion/graph2otel/issues/731)) ([c72610f](https://github.com/rknightion/graph2otel/commit/c72610fcac420701abb83d68c1d6dcf2d661f9d0))
* preserve identity in Teams collector and service health ([#718](https://github.com/rknightion/graph2otel/issues/718)) ([63f4209](https://github.com/rknightion/graph2otel/commit/63f420955c790450e96f4aeac4c0b5eecfc5cfd3))
* preserve instant Loki alert query type ([#701](https://github.com/rknightion/graph2otel/issues/701)) ([5fd0a2e](https://github.com/rknightion/graph2otel/commit/5fd0a2eb9c8aa077347b32dd9be2db65cbb9ec26))
* publish the latest adaptive throttle rate ([#747](https://github.com/rknightion/graph2otel/issues/747)) ([6699f32](https://github.com/rknightion/graph2otel/commit/6699f329e490ad1737e313d907becfada0dd7e67))
* separate Teams voice queue batches from event-time legs ([#729](https://github.com/rknightion/graph2otel/issues/729)) ([da11cdb](https://github.com/rknightion/graph2otel/commit/da11cdb90a277386fea5e360ad350b10b5018dea))
* stop intune-export 429s and alert on lost exports instead of absorbed 429s ([#710](https://github.com/rknightion/graph2otel/issues/710)) ([627e5d0](https://github.com/rknightion/graph2otel/commit/627e5d09cb769571e99c754e22129e5613121259))
* Teams dashboard panels that render wrongly in Grafana 13 ([#771](https://github.com/rknightion/graph2otel/issues/771)) ([5b796c2](https://github.com/rknightion/graph2otel/commit/5b796c2aae707bbdedd53946d9123b1a589a50eb))
* Teams dashboard verdict decimals, preset value header and availability sort ([#773](https://github.com/rknightion/graph2otel/issues/773)) ([9b1932b](https://github.com/rknightion/graph2otel/commit/9b1932b83ca806d1edfad2299d21f6eab74750fc))
* update compression decoder and generated chart documentation (GTO-0013) ([20618b7](https://github.com/rknightion/graph2otel/commit/20618b7f1e75908d598c0a5ee60f15e5c8706960))


### Refactoring

* share one instrumented transport across the admin API clients ([#739](https://github.com/rknightion/graph2otel/issues/739)) ([00914c6](https://github.com/rknightion/graph2otel/commit/00914c6d94ea48a9b02fe33b12cd3a8b85c78822))

## [2.1.1](https://github.com/rknightion/graph2otel/compare/v2.1.0...v2.1.1) (2026-10-28)


### Bug Fixes

* **deps:** update module github.com/microsoft/kiota-http-go to v1.6.0 ([#539](https://github.com/rknightion/graph2otel/issues/539)) ([ee52048](https://github.com/rknightion/graph2otel/commit/ee52048b9ca6f25ab1c548df9a69b6b43d19d9ad))
* **deps:** update module github.com/microsoftgraph/msgraph-sdk-go to v1.105.0 ([#532](https://github.com/rknightion/graph2otel/issues/532)) ([d9f11fe](https://github.com/rknightion/graph2otel/commit/d9f11fe2b3bdd0c31cf97a59acf30d3405ff5e83))
* **deps:** update module google.golang.org/grpc to v1.85.0 ([#537](https://github.com/rknightion/graph2otel/issues/537)) ([11f95c6](https://github.com/rknightion/graph2otel/commit/11f95c6ab85ec8136fb39523faddb0fbcab3bf5d))

## [2.1.0](https://github.com/rknightion/graph2otel/compare/v2.0.0...v2.1.0) (2026-10-21)


### Features

* **chart:** add Artifact Hub metadata and point home at the docs site ([cede7dd](https://github.com/rknightion/graph2otel/commit/cede7dd60d8cf2b897f7c1234eb08626ccc98547))


### Bug Fixes

* author is Rob Knight, not Rob Knighton ([a0797e6](https://github.com/rknightion/graph2otel/commit/a0797e649a944770954546cfe096c5e6b6e9c7d2))
* **ci:** repin rknightion/.github refs to v1.9.7 so Renovate can track them ([b942f2b](https://github.com/rknightion/graph2otel/commit/b942f2bf82804f3f338c564e39cad2f999a7dbce))
* **ci:** restore Renovate automerge gates ([#433](https://github.com/rknightion/graph2otel/issues/433)) ([9c0c6eb](https://github.com/rknightion/graph2otel/commit/9c0c6eb0e948518b8b9ee176de67d0297a50ebac))
* **deps:** build with Go 1.27.2 for the net/http, crypto/tls and html/template fixes ([afa54b0](https://github.com/rknightion/graph2otel/commit/afa54b04a450d0a16c048d545e03f287cf014afc))
* **deps:** bump golang.org/x/net to v0.60.0 ([4244f91](https://github.com/rknightion/graph2otel/commit/4244f91212fe70cad141924c7842d1a9a53cf1aa))
* **deps:** hold go-licenses on v1 and make Renovate enforce it ([c31be5f](https://github.com/rknightion/graph2otel/commit/c31be5fa950ddc225ee6632773c3f4f47ed1985d))
* **deps:** update module github.com/azure/azure-sdk-for-go/sdk/azcore to v1.23.0 ([#430](https://github.com/rknightion/graph2otel/issues/430)) ([4e640cd](https://github.com/rknightion/graph2otel/commit/4e640cd1bc116ac0ecc3603130c5c1d3f9adf4dd))
* **deps:** update module github.com/azure/azure-sdk-for-go/sdk/azcore to v1.23.1 ([#443](https://github.com/rknightion/graph2otel/issues/443)) ([4eb153b](https://github.com/rknightion/graph2otel/commit/4eb153b1fb9136ec241d8983d9c12de467f996c6))
* **deps:** update module github.com/azure/azure-sdk-for-go/sdk/azcore to v1.23.2 ([#483](https://github.com/rknightion/graph2otel/issues/483)) ([66cd126](https://github.com/rknightion/graph2otel/commit/66cd1267b776f76010f0041ef0f346448ce3d4f7))
* **deps:** update module github.com/azure/azure-sdk-for-go/sdk/azcore to v1.23.3 ([#498](https://github.com/rknightion/graph2otel/issues/498)) ([7414bf9](https://github.com/rknightion/graph2otel/commit/7414bf9dd9766b2e6c63388d7a4187829d740ea5))
* **deps:** update module github.com/azure/azure-sdk-for-go/sdk/azidentity to v1.14.1 ([#444](https://github.com/rknightion/graph2otel/issues/444)) ([5133e15](https://github.com/rknightion/graph2otel/commit/5133e1534c8d7f1f30cddb399d589c790f2840f2))
* **deps:** update module github.com/azure/azure-sdk-for-go/sdk/azidentity to v1.15.0 ([#511](https://github.com/rknightion/graph2otel/issues/511)) ([326ad43](https://github.com/rknightion/graph2otel/commit/326ad4351bb047f8efbb7d6a64f8fed80881c37b))
* **deps:** update module github.com/azure/azure-sdk-for-go/sdk/storage/azblob to v1.8.1 ([#466](https://github.com/rknightion/graph2otel/issues/466)) ([ebbf399](https://github.com/rknightion/graph2otel/commit/ebbf399ff7dd1074edc6f0094d8dce242575ab24))
* **deps:** update module github.com/azure/azure-sdk-for-go/sdk/storage/azblob to v1.8.2 ([#487](https://github.com/rknightion/graph2otel/issues/487)) ([e7dc49e](https://github.com/rknightion/graph2otel/commit/e7dc49ea6e6283ebed88a797e8da7de26e441fe9))
* **deps:** update module github.com/grafana/pyroscope-go to v1.4.2 ([#429](https://github.com/rknightion/graph2otel/issues/429)) ([9a47fdc](https://github.com/rknightion/graph2otel/commit/9a47fdc331f2c9bbf197539a371f4ea0146548a0))
* **deps:** update module github.com/grafana/pyroscope-go to v1.4.3 ([#485](https://github.com/rknightion/graph2otel/issues/485)) ([e7bd8e7](https://github.com/rknightion/graph2otel/commit/e7bd8e7d1eeebd758102c0bd1f7c25ce43cfee56))
* **deps:** update module github.com/knadh/koanf/providers/env/v2 to v2.0.2 ([#492](https://github.com/rknightion/graph2otel/issues/492)) ([5469a1f](https://github.com/rknightion/graph2otel/commit/5469a1fc8ffc8a0089532e0bdf4bf2a9b0a514c2))
* **deps:** update module github.com/knadh/koanf/v2 to v2.3.7 ([#478](https://github.com/rknightion/graph2otel/issues/478)) ([5c3b42a](https://github.com/rknightion/graph2otel/commit/5c3b42abb8ea552179ccc73d8e2671c2f850d46d))
* **deps:** update module github.com/knadh/koanf/v2 to v2.3.8 ([#501](https://github.com/rknightion/graph2otel/issues/501)) ([935fc73](https://github.com/rknightion/graph2otel/commit/935fc735dd5e2ef16a84be9bad3605d9e456404c))
* **deps:** update module github.com/knadh/koanf/v2 to v2.4.0 ([#512](https://github.com/rknightion/graph2otel/issues/512)) ([67162b6](https://github.com/rknightion/graph2otel/commit/67162b66adfbd0ecea0bf5fb2f4b3be92f5db5c7))
* **deps:** update module github.com/knadh/koanf/v2 to v2.4.1 ([#513](https://github.com/rknightion/graph2otel/issues/513)) ([a85ed8e](https://github.com/rknightion/graph2otel/commit/a85ed8e805f1c508e141f2738377bb248eb8b257))
* **deps:** update module github.com/microsoft/kiota-http-go to v1.5.7 ([#499](https://github.com/rknightion/graph2otel/issues/499)) ([1d3fb67](https://github.com/rknightion/graph2otel/commit/1d3fb6700197574518185245df5dd9110a1f41a8))
* **deps:** update module github.com/microsoft/kiota-http-go to v1.5.8 ([#508](https://github.com/rknightion/graph2otel/issues/508)) ([d11faa8](https://github.com/rknightion/graph2otel/commit/d11faa801e90c381650a2ebfa759a1ec31b00b50))
* **deps:** update module github.com/microsoft/kiota-http-go to v1.5.9 ([#515](https://github.com/rknightion/graph2otel/issues/515)) ([0bf8a15](https://github.com/rknightion/graph2otel/commit/0bf8a15685061e29abbda0007c1f24ba333407d6))
* **deps:** update module github.com/microsoftgraph/msgraph-sdk-go to v1.102.0 ([#462](https://github.com/rknightion/graph2otel/issues/462)) ([ac21f9f](https://github.com/rknightion/graph2otel/commit/ac21f9f924f00670f52dae8a975e75ba37b992ab))
* **deps:** update module github.com/microsoftgraph/msgraph-sdk-go to v1.103.0 ([#469](https://github.com/rknightion/graph2otel/issues/469)) ([b782409](https://github.com/rknightion/graph2otel/commit/b78240959fa7f0c28c7c4faca74598c172e63d28))
* **deps:** update module github.com/microsoftgraph/msgraph-sdk-go to v1.104.0 ([#500](https://github.com/rknightion/graph2otel/issues/500)) ([5fcb3bd](https://github.com/rknightion/graph2otel/commit/5fcb3bd5f261b7adf1e161c4a3b85718aba6dccf))
* **deps:** update module go.opentelemetry.io/proto/otlp to v1.11.1 ([#484](https://github.com/rknightion/graph2otel/issues/484)) ([5b2f4d4](https://github.com/rknightion/graph2otel/commit/5b2f4d429bb8ac93a5804a17d16ed742987a67d2))
* **deps:** update module golang.org/x/time to v0.16.0 ([#464](https://github.com/rknightion/graph2otel/issues/464)) ([a8da271](https://github.com/rknightion/graph2otel/commit/a8da27159fa023c3f4f4a6026ab498cce11d1b26))
* **deps:** update module google.golang.org/grpc to v1.83.1 ([#435](https://github.com/rknightion/graph2otel/issues/435)) ([7273b95](https://github.com/rknightion/graph2otel/commit/7273b95df32de8c2308bbe5adf6d8996c4093633))
* **deps:** update module google.golang.org/grpc to v1.83.2 ([#441](https://github.com/rknightion/graph2otel/issues/441)) ([628f316](https://github.com/rknightion/graph2otel/commit/628f3164b81c805b816286197d7a99925f8fe622))
* **deps:** update module google.golang.org/grpc to v1.84.0 ([#471](https://github.com/rknightion/graph2otel/issues/471)) ([d7df44e](https://github.com/rknightion/graph2otel/commit/d7df44e95f63980fbc3ef3013efce4e52a168b99))
* **deps:** update OpenTelemetry and preserve Graph retry bodies ([#442](https://github.com/rknightion/graph2otel/issues/442)) ([375c0ef](https://github.com/rknightion/graph2otel/commit/375c0ef14a0d6007c580ea0b91bd6168d9d23556))
* **docs:** stop two wrapped references rendering as page headings ([5278959](https://github.com/rknightion/graph2otel/commit/52789597c460a570763af93b8a54d216d6795a86))
* **exportjob:** stop Intune export bursts losing 6h of data to 429s ([0c9edbb](https://github.com/rknightion/graph2otel/commit/0c9edbbaee09b71af920ab0a880168fdb44d5144))
* **goreleaser:** disable module proxying so releases actually ship binaries ([7c00bf2](https://github.com/rknightion/graph2otel/commit/7c00bf29c659f85860446f10dc7ad15072b83452))
* **grafana-sync:** write into the hub's grafana/ subtree ([0801a2d](https://github.com/rknightion/graph2otel/commit/0801a2d9b03e8bbdcc4637f05e7499e0cb820ad3))
* **grafana:** quote collector regexes as PromQL raw strings ([4f4c202](https://github.com/rknightion/graph2otel/commit/4f4c202fb62dc8a10da53c8759537fc63049f376))
* **graphclient:** preserve POST payloads through Kiota retries ([a4aaef5](https://github.com/rknightion/graph2otel/commit/a4aaef5a4400d51b4223ddf71efafa465d087bbb))
* **helm:** chomp the permutations block scalar ([2acdb89](https://github.com/rknightion/graph2otel/commit/2acdb896b380a0af3b1b2c2f414c41f57d0b50e0))
* **test:** point the documentation gates at AGENTS.md, not the import stub ([ed4009e](https://github.com/rknightion/graph2otel/commit/ed4009eed9cca74faec35ecc934e921a800a75a1))

## [2.0.0](https://github.com/rknightion/graph2otel/compare/v1.0.0...v2.0.0) (2026-08-10)


### ⚠ BREAKING CHANGES

* **dashboards:** the six dashboard UIDs are retired and their files deleted. Any bookmark or link to intune-fleet-overview, graph2otel-entra-compliance, graph2otel-m365-services, graph2otel-defender-security, graph2otel-purview-compliance or graph2otel-self-obs must be repointed at /d/graph2otel. Panel deep links keep working unchanged: viewPanel keys on the numeric panel id, not the element name.

### Features

* **alerting:** add clickable runbooks, dashboard context, and annotation linting ([c837527](https://github.com/rknightion/graph2otel/commit/c8375274cb85ca0b0cc839225b7809e486f95ac6)), closes [#307](https://github.com/rknightion/graph2otel/issues/307)
* **alerting:** ship five portable detection examples, all paused ([d94458b](https://github.com/rknightion/graph2otel/commit/d94458b5195c449f7174f6b17db16beb3f5a66d0)), closes [#300](https://github.com/rknightion/graph2otel/issues/300)
* **annotations:** publish curated domain events, and generate entity pivots ([186b981](https://github.com/rknightion/graph2otel/commit/186b981e83f85da6d3c41974d8bc2b709cbaa1e1)), closes [#400](https://github.com/rknightion/graph2otel/issues/400) [#305](https://github.com/rknightion/graph2otel/issues/305)
* **availability:** expose collector state ([2074e01](https://github.com/rknightion/graph2otel/commit/2074e0125d0aba430885f7ce5bf8591210a18353)), closes [#292](https://github.com/rknightion/graph2otel/issues/292)
* **collectors:** add auth-method, CA, mailbox-usage and audit-bypass detail ([04653d2](https://github.com/rknightion/graph2otel/commit/04653d23c0ed0b7b177641d78348af6bdb50397c)), closes [#317](https://github.com/rknightion/graph2otel/issues/317) [#318](https://github.com/rknightion/graph2otel/issues/318) [#356](https://github.com/rknightion/graph2otel/issues/356) [#359](https://github.com/rknightion/graph2otel/issues/359)
* **collectors:** add privileged-group, accepted-domain and service-health-post coverage ([2483dd4](https://github.com/rknightion/graph2otel/commit/2483dd477b1a2875a25c3af012e484090b5e4345)), closes [#315](https://github.com/rknightion/graph2otel/issues/315) [#337](https://github.com/rknightion/graph2otel/issues/337) [#353](https://github.com/rknightion/graph2otel/issues/353) [#367](https://github.com/rknightion/graph2otel/issues/367)
* **dashboards:** add executive health summary ([b6efee6](https://github.com/rknightion/graph2otel/commit/b6efee623a46b302f810fb972487b955a9df71b2)), closes [#312](https://github.com/rknightion/graph2otel/issues/312)
* **dashboards:** add the Grafana v2 translation layer and its gates ([855acef](https://github.com/rknightion/graph2otel/commit/855acefb8d52da8782129e995094254d55e24ccd)), closes [#399](https://github.com/rknightion/graph2otel/issues/399)
* **dashboards:** annotate graph2otel starts, versions and configuration changes ([8c80228](https://github.com/rknightion/graph2otel/commit/8c80228b70ebda310b78cd961e9c0ac72cd7d736)), closes [#310](https://github.com/rknightion/graph2otel/issues/310)
* **dashboards:** explain collector availability ([ebba3c1](https://github.com/rknightion/graph2otel/commit/ebba3c1583c557ab1fcb80ae432f2ac72874938d)), closes [#303](https://github.com/rknightion/graph2otel/issues/303)
* **dashboards:** migrate the estate to one Grafana v2 dynamic dashboard ([97e08b6](https://github.com/rknightion/graph2otel/commit/97e08b69450fefa89e7bd1369599dcc290dba612)), closes [#311](https://github.com/rknightion/graph2otel/issues/311)
* **defender:** collect the bounded exposure graph and MDO rule assignment ([4ed2c00](https://github.com/rknightion/graph2otel/commit/4ed2c00e1f39972ee7340ade8fdefaeb707a9e25)), closes [#350](https://github.com/rknightion/graph2otel/issues/350) [#354](https://github.com/rknightion/graph2otel/issues/354)
* **docs:** take the fleet project icon for the site logo and favicon ([c5b0108](https://github.com/rknightion/graph2otel/commit/c5b010833cefef13b7020670754a6be87bbb1b69))
* **docs:** take the fleet-generated social card ([2caaa40](https://github.com/rknightion/graph2otel/commit/2caaa4075d2f169878c0951451efabd44a116c55))
* **entra,intune:** collect access-review progress, feature-update device outcomes and service activity ([0811619](https://github.com/rknightion/graph2otel/commit/081161978a7c6d07febbe96f19799dccd06e9040)), closes [#319](https://github.com/rknightion/graph2otel/issues/319) [#351](https://github.com/rknightion/graph2otel/issues/351) [#368](https://github.com/rknightion/graph2otel/issues/368) [#404](https://github.com/rknightion/graph2otel/issues/404)
* **entra:** collect directory recovery snapshot freshness and job health ([a467c3e](https://github.com/rknightion/graph2otel/commit/a467c3e0d58b4c516577ecc4913ee03f205ba59f)), closes [#334](https://github.com/rknightion/graph2otel/issues/334)
* **entra:** collect discovered related-tenant governance posture ([e627e02](https://github.com/rknightion/graph2otel/commit/e627e02ddb5ee46fe1d9f08d1f5d543fa2f8b317)), closes [#336](https://github.com/rknightion/graph2otel/issues/336)
* **entra:** collect Global Secure Access per-connection traffic logs ([4fce107](https://github.com/rknightion/graph2otel/commit/4fce107f6d59e4199b0293c2cd53c7f13504dc0b)), closes [#338](https://github.com/rknightion/graph2otel/issues/338)
* **entra:** collect role definitions, cross-tenant access, auth strength and agent governance ([d4293c8](https://github.com/rknightion/graph2otel/commit/d4293c8ab002c764632c680c97265c1514e891fa)), closes [#320](https://github.com/rknightion/graph2otel/issues/320) [#321](https://github.com/rknightion/graph2otel/issues/321) [#322](https://github.com/rknightion/graph2otel/issues/322) [#333](https://github.com/rknightion/graph2otel/issues/333)
* **gate:** add live semantic Grafana canary ([8a9d4b3](https://github.com/rknightion/graph2otel/commit/8a9d4b3f5350715729846dfc8317d88bc9edf2e2)), closes [#308](https://github.com/rknightion/graph2otel/issues/308)
* **gate:** validate every LogQL filter and group key against the catalog ([77810ce](https://github.com/rknightion/graph2otel/commit/77810ce50c594f2e24fd72d4d677305264ebfc0b)), closes [#306](https://github.com/rknightion/graph2otel/issues/306)
* **grafana:** alert on both data-loss counters ([9b15523](https://github.com/rknightion/graph2otel/commit/9b155235ec3dd1d3ce5b9802e1767427962c1279)), closes [#420](https://github.com/rknightion/graph2otel/issues/420)
* **grafana:** alert on OTLP export failures ([71eb181](https://github.com/rknightion/graph2otel/commit/71eb181d705e480b2e4f96c0a7c1df14b7c6dbed)), closes [#421](https://github.com/rknightion/graph2otel/issues/421)
* **m365,mdca:** collect collaboration activity reports and discovered shadow-IT apps ([f7745e8](https://github.com/rknightion/graph2otel/commit/f7745e898fe0a33b4ffc9872720ea7b0201788f4)), closes [#361](https://github.com/rknightion/graph2otel/issues/361) [#362](https://github.com/rknightion/graph2otel/issues/362)
* **m365:** add the shared per-mailbox Exchange fan-out gate ([fed98f8](https://github.com/rknightion/graph2otel/commit/fed98f8cb1041268d5f8890097f7d7e8d1d533da))
* **m365:** collect mailbox delegation and inbox rules per mailbox ([a936984](https://github.com/rknightion/graph2otel/commit/a93698457ccfeac376a11bf9542c1f8387f3fadb)), closes [#355](https://github.com/rknightion/graph2otel/issues/355) [#363](https://github.com/rknightion/graph2otel/issues/363)
* **m365:** collect outbound-spam and connection-filter policy posture ([4ca32f7](https://github.com/rknightion/graph2otel/commit/4ca32f758d9b828d800ed336ffccb0af617cf3a0)), closes [#357](https://github.com/rknightion/graph2otel/issues/357) [#358](https://github.com/rknightion/graph2otel/issues/358)
* **m365:** map DLP rule-match classification metadata, never the matched values ([df24b9f](https://github.com/rknightion/graph2otel/commit/df24b9fb666e8fa50a78d34d0ff3c8227b03ad9f)), closes [#370](https://github.com/rknightion/graph2otel/issues/370)
* mint release-please token from the OpenBao broker ([26c4531](https://github.com/rknightion/graph2otel/commit/26c45313cb0d2953deb824504e77fe1ae18e7c26))
* mint the docs-sync token from the OpenBao broker ([5e50913](https://github.com/rknightion/graph2otel/commit/5e5091312cdc4bb394df7c58cef19a442f5274fa))
* **ops:** add meaningful readiness ([6d0e195](https://github.com/rknightion/graph2otel/commit/6d0e195617d612eaf8516e832703d5f2e7f9c649)), closes [#267](https://github.com/rknightion/graph2otel/issues/267)
* **ops:** attribute ingest volume and cost ([6a97e7d](https://github.com/rknightion/graph2otel/commit/6a97e7d27e1df2c1738befdd168c7a8726ced96d)), closes [#289](https://github.com/rknightion/graph2otel/issues/289)
* **purview:** collect eDiscovery hold, source, and operation health ([863faa7](https://github.com/rknightion/graph2otel/commit/863faa79d662094541a48fb8b9cec41bea7c43a0)), closes [#323](https://github.com/rknightion/graph2otel/issues/323)
* **security:** ship six more paused detections and a generated hunting library ([d40d0a4](https://github.com/rknightion/graph2otel/commit/d40d0a4775c5f0cad3fedac136d72e64ddff0f3d)), closes [#313](https://github.com/rknightion/graph2otel/issues/313)
* **selfobs:** expose each window collector's watermark so a livelock is visible ([1e952db](https://github.com/rknightion/graph2otel/commit/1e952db5b31432138df1ad35d779c1541e68d3bf)), closes [#422](https://github.com/rknightion/graph2otel/issues/422)
* **telemetry:** expose OTLP delivery health ([d6d960d](https://github.com/rknightion/graph2otel/commit/d6d960d009524a185ef0d40247a716f86cac24e3)), closes [#268](https://github.com/rknightion/graph2otel/issues/268)
* **telemetry:** generate complete self-observability catalog ([9f903b2](https://github.com/rknightion/graph2otel/commit/9f903b2a04970dda773616d204e39038425f28b6)), closes [#288](https://github.com/rknightion/graph2otel/issues/288)
* **telemetry:** give each event domain its own logs resource ([3cbd879](https://github.com/rknightion/graph2otel/commit/3cbd879652442aa111b80e40a6d7f343bf1ba01d)), closes [#402](https://github.com/rknightion/graph2otel/issues/402)
* **telemetry:** reconcile source record outcomes ([f7339e8](https://github.com/rknightion/graph2otel/commit/f7339e805e40d2cc2b992a5ff4110c5995329fd6)), closes [#269](https://github.com/rknightion/graph2otel/issues/269)


### Bug Fixes

* **alerting:** make collector staleness interval-aware ([f71cf6e](https://github.com/rknightion/graph2otel/commit/f71cf6ea75dde3682b255293edd7270247cdbaa0)), closes [#299](https://github.com/rknightion/graph2otel/issues/299)
* **alerting:** ship no routing, contact points or notification policy ([1881eb2](https://github.com/rknightion/graph2otel/commit/1881eb293b2bec9a158d1aa2c406da3f78ea0c17)), closes [#293](https://github.com/rknightion/graph2otel/issues/293) [#296](https://github.com/rknightion/graph2otel/issues/296)
* **alerting:** surface evaluator failures ([55ff9ea](https://github.com/rknightion/graph2otel/commit/55ff9ead983ba7dc0c05f1b3a67d53ab2109e12f)), closes [#298](https://github.com/rknightion/graph2otel/issues/298)
* **alerts:** 10m pending window on g2o-collector-staleness ([7b04434](https://github.com/rknightion/graph2otel/commit/7b04434a8f2569460ff13f0ac3dab47265373507)), closes [#406](https://github.com/rknightion/graph2otel/issues/406)
* **alerts:** exclude Entra 50097 from the sign-in detection's CA limb ([197718b](https://github.com/rknightion/graph2otel/commit/197718b794528db964b45ae36318ab8e6b524c16)), closes [#426](https://github.com/rknightion/graph2otel/issues/426)
* **annotations:** correct two match predicates against live tenant data ([7f977e3](https://github.com/rknightion/graph2otel/commit/7f977e38d5576d21ca638c6e9f8e9967c4e524b9)), closes [#400](https://github.com/rknightion/graph2otel/issues/400)
* **annotations:** stop the shutdown drain and the stall test from hanging ([31a30ec](https://github.com/rknightion/graph2otel/commit/31a30ecc05d0eabe02076cc553e9b14c835300f6)), closes [#403](https://github.com/rknightion/graph2otel/issues/403)
* **auth:** bind credentials to configured tenant ([1b8069c](https://github.com/rknightion/graph2otel/commit/1b8069cdae01ab0b0a19fe79fd53ce8c5eedaa26)), closes [#266](https://github.com/rknightion/graph2otel/issues/266)
* **build:** copy local modules before download ([468d4a0](https://github.com/rknightion/graph2otel/commit/468d4a04de942b821321a9732744b46361cd7907)), closes [#289](https://github.com/rknightion/graph2otel/issues/289)
* **ci:** pin gcx output format in the rule deployer, and refuse an unread push ([fc5cb94](https://github.com/rknightion/graph2otel/commit/fc5cb94c2c9c1865662e43be2b17c058d3e6450e)), closes [#413](https://github.com/rknightion/graph2otel/issues/413)
* **ci:** read gcx's mutation batch when it is pretty-printed, not only as JSON-lines ([912fca0](https://github.com/rknightion/graph2otel/commit/912fca0ef90efd50919427a9179e081aea44b090)), closes [#413](https://github.com/rknightion/graph2otel/issues/413)
* **collectors:** correct availability and update decoding ([2cdd71e](https://github.com/rknightion/graph2otel/commit/2cdd71ecbf6da4f324bdf4fbb1b60f6779d49981)), closes [#396](https://github.com/rknightion/graph2otel/issues/396) [#397](https://github.com/rknightion/graph2otel/issues/397)
* **config:** reject unknown configuration ([2277ba1](https://github.com/rknightion/graph2otel/commit/2277ba141aebf24a1a8d3cc08ab1b8b8a5fdc373))
* **dashboards:** apply every cited threshold, and gate that they are applied ([e75d76d](https://github.com/rknightion/graph2otel/commit/e75d76d735e13bfdb7e80e460383f8a70a79c38b)), closes [#304](https://github.com/rknightion/graph2otel/issues/304)
* **dashboards:** preserve tenant identity ([ee7acec](https://github.com/rknightion/graph2otel/commit/ee7acec955fb6a30ff4da3d5bed25b5d040ab210)), closes [#301](https://github.com/rknightion/graph2otel/issues/301)
* **dashboards:** select the intended Prometheus and Loki datasources ([2566636](https://github.com/rknightion/graph2otel/commit/2566636299cfab9d0ae1db5d1b232ed337e84a41)), closes [#295](https://github.com/rknightion/graph2otel/issues/295)
* **deps:** update module github.com/knadh/koanf/parsers/yaml to v1.1.1 ([#409](https://github.com/rknightion/graph2otel/issues/409)) ([1830156](https://github.com/rknightion/graph2otel/commit/183015612c3251423634e311d8ea57b49a22c47a))
* **deps:** update module github.com/knadh/koanf/providers/env/v2 to v2.0.1 ([#410](https://github.com/rknightion/graph2otel/issues/410)) ([33b4672](https://github.com/rknightion/graph2otel/commit/33b4672e242664ac9ba261c7b75b539ae438f24c))
* **deps:** update module github.com/knadh/koanf/providers/structs to v1.0.1 ([#411](https://github.com/rknightion/graph2otel/issues/411)) ([d3fce2e](https://github.com/rknightion/graph2otel/commit/d3fce2e00340034cda821ff4cd8b65e15c60531c))
* **deps:** update module github.com/knadh/koanf/v2 to v2.3.6 ([#412](https://github.com/rknightion/graph2otel/issues/412)) ([a64175e](https://github.com/rknightion/graph2otel/commit/a64175e5917f7f5edc2a088a9ad2248531033f3d))
* **deps:** update module github.com/microsoftgraph/msgraph-sdk-go to v1.101.0 ([#416](https://github.com/rknightion/graph2otel/issues/416)) ([ef44e53](https://github.com/rknightion/graph2otel/commit/ef44e53ff0bbf349a832f4aa696f264b1a7a081c))
* **deps:** update module go.opentelemetry.io/proto/otlp to v1.11.0 ([#391](https://github.com/rknightion/graph2otel/issues/391)) ([687897e](https://github.com/rknightion/graph2otel/commit/687897e4b9d5557eea4971ce2f78427ee25d1544))
* **deps:** update module go.yaml.in/yaml/v3 to v3.0.5 ([#394](https://github.com/rknightion/graph2otel/issues/394)) ([14e5dcf](https://github.com/rknightion/graph2otel/commit/14e5dcf57785efd6763ba1fa9f71ac372ddae313))
* **deps:** update module google.golang.org/grpc to v1.83.0 ([#392](https://github.com/rknightion/graph2otel/issues/392)) ([7f917a2](https://github.com/rknightion/graph2otel/commit/7f917a2c427e2095758e0e74644adf1f5219f744))
* **deps:** update OpenTelemetry to v1.45.0/v0.21.0 and re-vendor both forks ([df96d7c](https://github.com/rknightion/graph2otel/commit/df96d7cdedc360dc92ae764a0106ca9b18dd58a7)), closes [#390](https://github.com/rknightion/graph2otel/issues/390)
* **entra:** count privileged-group membership transitively ([099ba59](https://github.com/rknightion/graph2otel/commit/099ba59609a522316bb0140cca44fbed5c8b5faa)), closes [#337](https://github.com/rknightion/graph2otel/issues/337)
* **entra:** emit service-principal ownership twins ([04bb058](https://github.com/rknightion/graph2otel/commit/04bb0582364738d71813132ce7767ef802910f05)), closes [#316](https://github.com/rknightion/graph2otel/issues/316)
* **gate:** include Grafana assets in the full check ([98fc188](https://github.com/rknightion/graph2otel/commit/98fc1881027b695c704881a37453bb8dc8fd08b7)), closes [#314](https://github.com/rknightion/graph2otel/issues/314)
* **grafana:** deploy rules as App Platform resources with semantic read-back ([2189448](https://github.com/rknightion/graph2otel/commit/21894489ef87b01bd78b6e14c9305b26d3ede05a)), closes [#294](https://github.com/rknightion/graph2otel/issues/294)
* **grafana:** update an ungrouped rule's content instead of skipping it ([c66c4b1](https://github.com/rknightion/graph2otel/commit/c66c4b154855177c1b16bb5da8fbbcccc4738aaa))
* **ingest:** harden transport and checkpoint integrity ([34d2f21](https://github.com/rknightion/graph2otel/commit/34d2f21d0b9753bda1ab77b6a3e6c68139385d69)), closes [#270](https://github.com/rknightion/graph2otel/issues/270) [#271](https://github.com/rknightion/graph2otel/issues/271) [#272](https://github.com/rknightion/graph2otel/issues/272) [#273](https://github.com/rknightion/graph2otel/issues/273) [#274](https://github.com/rknightion/graph2otel/issues/274) [#276](https://github.com/rknightion/graph2otel/issues/276) [#277](https://github.com/rknightion/graph2otel/issues/277) [#278](https://github.com/rknightion/graph2otel/issues/278) [#279](https://github.com/rknightion/graph2otel/issues/279) [#280](https://github.com/rknightion/graph2otel/issues/280) [#281](https://github.com/rknightion/graph2otel/issues/281) [#282](https://github.com/rknightion/graph2otel/issues/282) [#283](https://github.com/rknightion/graph2otel/issues/283) [#285](https://github.com/rknightion/graph2otel/issues/285)
* **ingest:** never emit a log record older than the backend accept window ([b4fcaec](https://github.com/rknightion/graph2otel/commit/b4fcaec4b49250ef1246626bb0615c006b414f26)), closes [#401](https://github.com/rknightion/graph2otel/issues/401)
* **integrity:** harden preflight and operator truth ([7bb3fe9](https://github.com/rknightion/graph2otel/commit/7bb3fe97bc403ac5f80e0bf187a7a337a9cd5803)), closes [#264](https://github.com/rknightion/graph2otel/issues/264) [#275](https://github.com/rknightion/graph2otel/issues/275) [#284](https://github.com/rknightion/graph2otel/issues/284) [#286](https://github.com/rknightion/graph2otel/issues/286) [#287](https://github.com/rknightion/graph2otel/issues/287)
* **intune:** harden startup API edge cases ([99623a9](https://github.com/rknightion/graph2otel/commit/99623a99c4531b9d6d0579b6b3c301113359ee7f)), closes [#398](https://github.com/rknightion/graph2otel/issues/398)
* pass the JWT role explicitly for docs-sync ([21d0a57](https://github.com/rknightion/graph2otel/commit/21d0a573288ffadca1ced8fde27fefc115a6f009))
* **recording-rules:** preserve tenant identity ([84b9381](https://github.com/rknightion/graph2otel/commit/84b938118ea39660c37251b97bc81a64cbc5401d)), closes [#297](https://github.com/rknightion/graph2otel/issues/297)
* **recording-rules:** retire both Loki recording rules ([703ab88](https://github.com/rknightion/graph2otel/commit/703ab884d6782e84722f19ccd3105861d621d926)), closes [#297](https://github.com/rknightion/graph2otel/issues/297)
* **scheduler:** cold-start target never cleared, livelocking 8 collectors ([c47ee47](https://github.com/rknightion/graph2otel/commit/c47ee47a5bbe73b5db5a42b4e698f5f59e7f3f2b)), closes [#417](https://github.com/rknightion/graph2otel/issues/417)
* **selfobs:** a declined tenant-entitlement 403 no longer ratchets scrape staleness ([a6b0038](https://github.com/rknightion/graph2otel/commit/a6b0038724e92faa3e2c513c4419cc766b53f7f2)), closes [#408](https://github.com/rknightion/graph2otel/issues/408)
* **signins:** stamp sign_in_event_types on v1.0-polled interactive sign-ins ([6215b4f](https://github.com/rknightion/graph2otel/commit/6215b4f5a3d75a5da176c088d6c495aaa0c83254)), closes [#418](https://github.com/rknightion/graph2otel/issues/418)
* **telemetry:** clip oversized log-record attributes instead of losing the record ([864e6c6](https://github.com/rknightion/graph2otel/commit/864e6c6d053dc6e1d211ccd0028294aeacf0ec66)), closes [#419](https://github.com/rknightion/graph2otel/issues/419)


### Performance

* **blob:** one shared 15m listing cadence, configurable, with the two metric collectors pinned ([00d6227](https://github.com/rknightion/graph2otel/commit/00d6227f1f9bd6cbbc2a82127bb7a484132c4f66)), closes [#425](https://github.com/rknightion/graph2otel/issues/425)
* **dashboards:** add reproducible baseline harness ([871725c](https://github.com/rknightion/graph2otel/commit/871725c854f7daa1802140585862c1fef503b8c9)), closes [#309](https://github.com/rknightion/graph2otel/issues/309)
* **dashboards:** gate the per-leaf panel budget ([96d3ebf](https://github.com/rknightion/graph2otel/commit/96d3ebf3d41725c02e9a59cd4d7c747e4e829931)), closes [#309](https://github.com/rknightion/graph2otel/issues/309)
* **dashboards:** measure render latency from a scheduled read-only lane ([5fb7873](https://github.com/rknightion/graph2otel/commit/5fb7873644ba13c202acab6c67170bcc3a6da4b5)), closes [#309](https://github.com/rknightion/graph2otel/issues/309)
* **dashboards:** set a render breakage tripwire and close the budget question ([cf8932b](https://github.com/rknightion/graph2otel/commit/cf8932ba3b32945835f5a50845df2242b6c5eb12)), closes [#309](https://github.com/rknightion/graph2otel/issues/309)
* **logpipeline:** stream ordered pages ([066c8aa](https://github.com/rknightion/graph2otel/commit/066c8aa33710f007dc4295e0a87a78404515fc88)), closes [#291](https://github.com/rknightion/graph2otel/issues/291)

## [1.0.0](https://github.com/rknightion/graph2otel/compare/v0.1.0...v1.0.0) (2026-07-25)


### ⚠ BREAKING CHANGES

* **m365:** rename user_principal_name to user_id on both audit signals - the name claimed a shape the value does not have
* **telemetry:** stamp tenant_id on every domain signal - two tenants' metrics were the same series

### Features

* **admin:** /healthz + per-collector status page ([5b7e0ac](https://github.com/rknightion/graph2otel/commit/5b7e0ac99d0865083dfc7991090cc2dabaaf083d)), closes [#12](https://github.com/rknightion/graph2otel/issues/12)
* **admin:** align console with fleet standard — tabbed layout, auto-refresh, wider table ([#206](https://github.com/rknightion/graph2otel/issues/206)) ([e17788a](https://github.com/rknightion/graph2otel/commit/e17788a1e361a6225dd115da989a0611544ba84b))
* **admin:** richer per-collector/per-tenant status page ([#85](https://github.com/rknightion/graph2otel/issues/85)) ([fd361c9](https://github.com/rknightion/graph2otel/commit/fd361c9c08db1e857eb5a6ea58f2deb241dfad46))
* **admin:** runtime, throughput, fleet and headroom trend charts ([e4a7439](https://github.com/rknightion/graph2otel/commit/e4a743994a031acdc5548d67f29b9f5261d4bca3)), closes [#227](https://github.com/rknightion/graph2otel/issues/227)
* **admin:** surface ingest transport + twin coverage in status UI ([#178](https://github.com/rknightion/graph2otel/issues/178) Part A) ([1f4dcb8](https://github.com/rknightion/graph2otel/commit/1f4dcb817909c514b8f2c8e3e4e4cade712c6775))
* **admin:** surface per-collector checkpoint cursor state in status UI ([#178](https://github.com/rknightion/graph2otel/issues/178) Part B) ([5f75ac9](https://github.com/rknightion/graph2otel/commit/5f75ac9d6c17c7465bb02616bc8240be9146f848))
* **admin:** throttle-headroom panel + profiling docs; close pprof AC N/A ([#85](https://github.com/rknightion/graph2otel/issues/85)) ([2e69d67](https://github.com/rknightion/graph2otel/commit/2e69d67dcebe47b8f23107633f86d583959652bd))
* **alerts:** example Grafana alert rules for expiry, compliance, staleness & throttle (M6 [#30](https://github.com/rknightion/graph2otel/issues/30)) ([ff22eb0](https://github.com/rknightion/graph2otel/commit/ff22eb0d6d8b8f21f6a477ed96ee92b331473ab7))
* **auth:** per-tenant DefaultAzureCredential wiring + Graph scope ([06396c5](https://github.com/rknightion/graph2otel/commit/06396c5f85a0ba54834c3e4027740847353f14b7)), closes [#3](https://github.com/rknightion/graph2otel/issues/3)
* **blobpipeline:** byte-offset engine for Azure Storage blob ingest ([fca3c08](https://github.com/rknightion/graph2otel/commit/fca3c089b7997562c8c59e09be19a2a2b7846373)), closes [#89](https://github.com/rknightion/graph2otel/issues/89)
* **blobpipeline:** metric-derivation seam + recency-window gate fn ([#128](https://github.com/rknightion/graph2otel/issues/128)) ([2b3dd46](https://github.com/rknightion/graph2otel/commit/2b3dd46b92b882034f0e006da0cd3723db79f376))
* **blobpipeline:** opt-in exclude_self drops the poller's own exhaust from blob ingest ([ad92d56](https://github.com/rknightion/graph2otel/commit/ad92d56a2abcb49832f77250b1a8a1c1d9208472)), closes [#154](https://github.com/rknightion/graph2otel/issues/154)
* **blobpipeline:** recency gate + gate self-obs metrics and per-tick summary log ([#128](https://github.com/rknightion/graph2otel/issues/128)) ([51a3537](https://github.com/rknightion/graph2otel/commit/51a3537f84f99ea1c72b16e4d7bef31efc1bbb23))
* **checkpoint:** file-based per-tenant+endpoint CheckpointStore ([6adfce2](https://github.com/rknightion/graph2otel/commit/6adfce256aac7be503ad5dc69bd68ac23e679d89)), closes [#7](https://github.com/rknightion/graph2otel/issues/7)
* **cmd:** wire the M1 composition root (telemetry provider + admin server) ([eb2a95b](https://github.com/rknightion/graph2otel/commit/eb2a95b91bce0afb743c9cd05117abb6bfe5771a))
* **collector:** collector framework + per-collector self-observability ([a830310](https://github.com/rknightion/graph2otel/commit/a830310baeed7ad9b899cc7e9298d198d7af8386)), closes [#6](https://github.com/rknightion/graph2otel/issues/6) [#9](https://github.com/rknightion/graph2otel/issues/9)
* **collectors:** 6 Intune export-report gaps from the [#202](https://github.com/rknightion/graph2otel/issues/202) catalog sweep ([9fc685e](https://github.com/rknightion/graph2otel/commit/9fc685eb2a338b71ec570ba16a85cb0d7cc1f836)), closes [#204](https://github.com/rknightion/graph2otel/issues/204)
* **collectors:** add defender.email_post_delivery and quarantine audit coverage ([5bb442c](https://github.com/rknightion/graph2otel/commit/5bb442cd7e4cef35ce741e8a1868970a327d715d)), closes [#233](https://github.com/rknightion/graph2otel/issues/233)
* **collectors:** add defender.quarantine — queue depth over Exchange Online ([073eb8e](https://github.com/rknightion/graph2otel/commit/073eb8e948d06ef9d6f075dea88a568ec507a62e)), closes [#233](https://github.com/rknightion/graph2otel/issues/233)
* **collectors:** an EXO-transport window path, and a HighVolume opt-in ([e7e8a6e](https://github.com/rknightion/graph2otel/commit/e7e8a6efbc2cdcbb49b54826890b40f9969e87b3)), closes [#254](https://github.com/rknightion/graph2otel/issues/254)
* **collectors:** beta collector opt-in seam ([59ac9ff](https://github.com/rknightion/graph2otel/commit/59ac9ff3cf50b2625d0b3add6e266481fee7bc7d))
* **collectors:** Defender + message-center on by default; Experimental means Graph-beta only ([8cf65f5](https://github.com/rknightion/graph2otel/commit/8cf65f558c1e6d4ef96ca84e0069421cd311cc10)), closes [#183](https://github.com/rknightion/graph2otel/issues/183)
* **collectors:** Defender incidents, M365 unified audit, Purview labels ([#92](https://github.com/rknightion/graph2otel/issues/92), [#97](https://github.com/rknightion/graph2otel/issues/97), [#101](https://github.com/rknightion/graph2otel/issues/101)) ([b66596d](https://github.com/rknightion/graph2otel/commit/b66596ddce55f256feac051992ecd8e320fa432e))
* **collectors:** Entra app/SP credential expiry buckets (flagship) ([c7cc115](https://github.com/rknightion/graph2otel/commit/c7cc115fa762b3794e9e8aab19a9222de860b757)), closes [#48](https://github.com/rknightion/graph2otel/issues/48)
* **collectors:** Entra authentication-methods policy config gauges ([3555357](https://github.com/rknightion/graph2otel/commit/3555357a489563aa4752027426f33bbc362e8094)), closes [#72](https://github.com/rknightion/graph2otel/issues/72)
* **collectors:** Entra Conditional Access + named location posture gauges ([16d4c7b](https://github.com/rknightion/graph2otel/commit/16d4c7b446c424f5d82ebf8764c65a05636d6b75)), closes [#58](https://github.com/rknightion/graph2otel/issues/58)
* **collectors:** Entra consent surface privileged-grant gauges ([02f5ff5](https://github.com/rknightion/graph2otel/commit/02f5ff5bf3660b3b056e3af82dc1b9d4cde3e1c2)), closes [#70](https://github.com/rknightion/graph2otel/issues/70)
* **collectors:** Entra directory roles + PIM assignment gauges ([ff33946](https://github.com/rknightion/graph2otel/commit/ff33946d518731bfeae5b32cfae7797d324b7c22)), closes [#66](https://github.com/rknightion/graph2otel/issues/66)
* **collectors:** Entra directory-audit, provisioning, risk-detection & security-alert logs ([d7814ce](https://github.com/rknightion/graph2otel/commit/d7814cea84b0fbd10e95fc9ec1bb5c2b01faadc4)), closes [#22](https://github.com/rknightion/graph2otel/issues/22) [#23](https://github.com/rknightion/graph2otel/issues/23) [#24](https://github.com/rknightion/graph2otel/issues/24) [#25](https://github.com/rknightion/graph2otel/issues/25)
* **collectors:** Entra directory-device aggregate + stale gauges ([4edea3c](https://github.com/rknightion/graph2otel/commit/4edea3c343df3098c6519686c69d2409ea08efea)), closes [#44](https://github.com/rknightion/graph2otel/issues/44)
* **collectors:** Entra domains verification/federation posture gauges ([be169c8](https://github.com/rknightion/graph2otel/commit/be169c81f3312fee093395968acd49560c1a1486)), closes [#46](https://github.com/rknightion/graph2otel/issues/46)
* **collectors:** Entra groups population + role-assignable gauges ([c02d4e5](https://github.com/rknightion/graph2otel/commit/c02d4e529344489b4617380f946387b9f2fded30)), closes [#43](https://github.com/rknightion/graph2otel/issues/43)
* **collectors:** Entra licensing subscribedSku utilization gauges ([e6f6244](https://github.com/rknightion/graph2otel/commit/e6f62449a8e815e0f04a81fb1a4a81e42056d270)), closes [#45](https://github.com/rknightion/graph2otel/issues/45)
* **collectors:** Entra MFA/auth-methods registration summaries ([9d3db52](https://github.com/rknightion/graph2otel/commit/9d3db52d2386d3afb66e44f45b15c0c5d6fa90f4)), closes [#69](https://github.com/rknightion/graph2otel/issues/69)
* **collectors:** Entra organization tenant + dir-sync freshness gauges ([bc0d5a3](https://github.com/rknightion/graph2otel/commit/bc0d5a36e093df5b75090e7e62e55c8f44e254bb)), closes [#47](https://github.com/rknightion/graph2otel/issues/47)
* **collectors:** Entra recommendations gauges (beta, opt-in) ([e1c222d](https://github.com/rknightion/graph2otel/commit/e1c222d4235440b1e86a01a1b212928b2049a31b)), closes [#74](https://github.com/rknightion/graph2otel/issues/74)
* **collectors:** Entra risky users + risky service principals gauges ([5a9ce18](https://github.com/rknightion/graph2otel/commit/5a9ce18f63c7dc52c9939e1355509d364c228175)), closes [#71](https://github.com/rknightion/graph2otel/issues/71)
* **collectors:** Entra Secure Score + control-profile gauges ([e4683dc](https://github.com/rknightion/graph2otel/commit/e4683dcc92c8c03a43a084622cbc9227d9522ee1)), closes [#68](https://github.com/rknightion/graph2otel/issues/68)
* **collectors:** Entra sign-in log WindowCollectors (interactive + beta streams) ([7e55f03](https://github.com/rknightion/graph2otel/commit/7e55f030809726dd7c1cc95f73dad884ad0db5f5)), closes [#18](https://github.com/rknightion/graph2otel/issues/18) [#19](https://github.com/rknightion/graph2otel/issues/19) [#20](https://github.com/rknightion/graph2otel/issues/20) [#21](https://github.com/rknightion/graph2otel/issues/21)
* **collectors:** Entra SP/credential sign-in activity gauges (beta) ([d4f2cae](https://github.com/rknightion/graph2otel/commit/d4f2cae2e8df4e1925ea75bbfb02c63b69f4f55e)), closes [#75](https://github.com/rknightion/graph2otel/issues/75)
* **collectors:** Entra terms-of-use agreements + acceptance gauges ([22c42d1](https://github.com/rknightion/graph2otel/commit/22c42d127d439fe4b846ac5f7eb48d636a8b98af)), closes [#73](https://github.com/rknightion/graph2otel/issues/73)
* **collectors:** Entra users population + stale-account gauges ([98bd0f1](https://github.com/rknightion/graph2otel/commit/98bd0f17d41479c8f119b7977932de918152ba13)), closes [#39](https://github.com/rknightion/graph2otel/issues/39)
* **collectors:** entra.deleted_items — directory recycle-bin census ([#191](https://github.com/rknightion/graph2otel/issues/191)) ([3647b21](https://github.com/rknightion/graph2otel/commit/3647b2149541df346eb5432878da612dd0a94009))
* **collectors:** entra.graph_activity reads MicrosoftGraphActivityLogs from blob ([8027d10](https://github.com/rknightion/graph2otel/commit/8027d106cc4922b36483f4cf27faf7627ec0bc79)), closes [#89](https://github.com/rknightion/graph2otel/issues/89)
* **collectors:** entra.graph_activity.endpoint_requests counter + URI normalization ([#185](https://github.com/rknightion/graph2otel/issues/185)) ([bbdcb58](https://github.com/rknightion/graph2otel/commit/bbdcb5826f88da43180b9d08502ef9a6b9142e9b))
* **collectors:** entra.graph_activity.requests recency-gated counter ([#128](https://github.com/rknightion/graph2otel/issues/128)) ([441e193](https://github.com/rknightion/graph2otel/commit/441e19394e79aa43de9a5978f874a3414f0bd9be))
* **collectors:** entra.graph_notifications + intune.compliance_alerts blob collectors ([60d7571](https://github.com/rknightion/graph2otel/commit/60d75718aaf133a5b288baff961785bc11f9e410)), closes [#134](https://github.com/rknightion/graph2otel/issues/134)
* **collectors:** entra.risk_detections UserRiskEvents blob source ([#135](https://github.com/rknightion/graph2otel/issues/135)-C) ([9f4a4be](https://github.com/rknightion/graph2otel/commit/9f4a4bed35317edd93a203e9c3a89afe8adbff33))
* **collectors:** entra.risky_agents + entra.agent_risk_detections — Entra Agent ID risk (beta, read-only) ([99670c8](https://github.com/rknightion/graph2otel/commit/99670c83f67648c2d5d70de5c4387dbf09128d84)), closes [#133](https://github.com/rknightion/graph2otel/issues/133)
* **collectors:** entra.service_principal_risk_detections ([#133](https://github.com/rknightion/graph2otel/issues/133) SP half) ([90b3708](https://github.com/rknightion/graph2otel/commit/90b37086df3b8b7b4b269b7285e64da4650d0c6c))
* **collectors:** entra.service_principal_risk_detections maps MITRE technique ([#133](https://github.com/rknightion/graph2otel/issues/133)) ([3e0a7b8](https://github.com/rknightion/graph2otel/commit/3e0a7b83bc5e6e74aaad7c9a66d25a37e87d751a))
* **collectors:** entra.signin.count across the blob sign-in family ([#187](https://github.com/rknightion/graph2otel/issues/187)) ([fdc92d8](https://github.com/rknightion/graph2otel/commit/fdc92d808b9a66c6e942c91400e472d1295050da))
* **collectors:** EPM user/publisher attribution + per-device encryption posture ([bfbe749](https://github.com/rknightion/graph2otel/commit/bfbe74932184e1e66763d7f668684604638a6c13))
* **collectors:** expose detected license Caps on collector Deps ([8360b9b](https://github.com/rknightion/graph2otel/commit/8360b9bdbf8bbbb7466289f691633062e25ed534))
* **collectors:** five bounded posture signals riding existing fetches ([b2dfa9d](https://github.com/rknightion/graph2otel/commit/b2dfa9d59a699857a60ace90c30f6aeeb6e63617)), closes [#124](https://github.com/rknightion/graph2otel/issues/124) [#125](https://github.com/rknightion/graph2otel/issues/125) [#122](https://github.com/rknightion/graph2otel/issues/122) [#173](https://github.com/rknightion/graph2otel/issues/173) [#123](https://github.com/rknightion/graph2otel/issues/123)
* **collectors:** five collectors off the Phase 6 grants, plus two silent data-loss fixes ([3d129cb](https://github.com/rknightion/graph2otel/commit/3d129cbfc85b9ac41f0daec5a822c3280cd69ba3)), closes [#255](https://github.com/rknightion/graph2otel/issues/255) [#256](https://github.com/rknightion/graph2otel/issues/256) [#257](https://github.com/rknightion/graph2otel/issues/257) [#258](https://github.com/rknightion/graph2otel/issues/258) [#259](https://github.com/rknightion/graph2otel/issues/259) [#260](https://github.com/rknightion/graph2otel/issues/260) [#261](https://github.com/rknightion/graph2otel/issues/261)
* **collectors:** intune boot-security, Autopilot-V2 + EPM-elevations exports ([96b0591](https://github.com/rknightion/graph2otel/commit/96b05911d1fff77e2959e920bb84f3cfecd6e844))
* **collectors:** Intune config, apps, update & security metrics (M4 wave 2) ([17a1502](https://github.com/rknightion/graph2otel/commit/17a15029733edafd6c6b9735db1c3752ab956ebc)), closes [#53](https://github.com/rknightion/graph2otel/issues/53) [#54](https://github.com/rknightion/graph2otel/issues/54) [#56](https://github.com/rknightion/graph2otel/issues/56) [#57](https://github.com/rknightion/graph2otel/issues/57) [#59](https://github.com/rknightion/graph2otel/issues/59) [#60](https://github.com/rknightion/graph2otel/issues/60) [#63](https://github.com/rknightion/graph2otel/issues/63) [#64](https://github.com/rknightion/graph2otel/issues/64) [#65](https://github.com/rknightion/graph2otel/issues/65)
* **collectors:** Intune device, compliance & inventory metrics (M4 wave 1) ([d427cdf](https://github.com/rknightion/graph2otel/commit/d427cdf9d59e2acc09dbb43a6dac32e0fb41e87b)), closes [#49](https://github.com/rknightion/graph2otel/issues/49) [#50](https://github.com/rknightion/graph2otel/issues/50) [#51](https://github.com/rknightion/graph2otel/issues/51) [#52](https://github.com/rknightion/graph2otel/issues/52) [#55](https://github.com/rknightion/graph2otel/issues/55) [#61](https://github.com/rknightion/graph2otel/issues/61) [#62](https://github.com/rknightion/graph2otel/issues/62) [#67](https://github.com/rknightion/graph2otel/issues/67)
* **collectors:** Intune export-report metrics — app install, certs, Defender (M5) ([fe68c16](https://github.com/rknightion/graph2otel/commit/fe68c16f0448638e6248e82d117d4065876e0603)), closes [#37](https://github.com/rknightion/graph2otel/issues/37) [#41](https://github.com/rknightion/graph2otel/issues/41) [#42](https://github.com/rknightion/graph2otel/issues/42)
* **collectors:** Intune log WindowCollectors + reports export subsystem (M5 foundations) ([971667e](https://github.com/rknightion/graph2otel/commit/971667edade07309b6e9634e031b73b71b6774e6)), closes [#14](https://github.com/rknightion/graph2otel/issues/14) [#15](https://github.com/rknightion/graph2otel/issues/15) [#16](https://github.com/rknightion/graph2otel/issues/16) [#17](https://github.com/rknightion/graph2otel/issues/17)
* **collectors:** intune.autopilot_deployment_apps + _scripts — device-prep V2 Apps/Scripts tabs ([14c14cb](https://github.com/rknightion/graph2otel/commit/14c14cb4c9b6fdd0527f7376429942eeadd6029c)), closes [#202](https://github.com/rknightion/graph2otel/issues/202)
* **collectors:** intune.cloud_pc_audit — Windows 365 admin-audit blob source ([#198](https://github.com/rknightion/graph2otel/issues/198)) ([4608e59](https://github.com/rknightion/graph2otel/commit/4608e5970f1c5d6be668eb7df4fb9cf3fc3764f8))
* **collectors:** intune.devices — compliance grace-period expiry on the twin ([#193](https://github.com/rknightion/graph2otel/issues/193)) ([5059d84](https://github.com/rknightion/graph2otel/commit/5059d8401b5e0975ea02997dc7b397c6effbc831))
* **collectors:** intune.devices_blob — Devices twin via keep-gauges/suppress-twin ([#135](https://github.com/rknightion/graph2otel/issues/135)-F) ([635421d](https://github.com/rknightion/graph2otel/commit/635421dae6411d2065a424e0f5d40621b50a3a6b))
* **collectors:** intune.endpoint_analytics — OS-version app-health aggregate ([#194](https://github.com/rknightion/graph2otel/issues/194)) ([770aaaa](https://github.com/rknightion/graph2otel/commit/770aaaa84e37f6a715c1176357cdd2b2144f429a))
* **collectors:** intune.endpoint_analytics — Windows 11 upgrade readiness (WFA) ([77af941](https://github.com/rknightion/graph2otel/commit/77af941c669f313be7259f8f2120e9feae12be20)), closes [#194](https://github.com/rknightion/graph2otel/issues/194)
* **collectors:** intune.epm_elevation_events — per-elevation SIEM stream over an export watermark ([9883cfd](https://github.com/rknightion/graph2otel/commit/9883cfd74289fbd252f5fea525f3e371ac102997)), closes [#205](https://github.com/rknightion/graph2otel/issues/205)
* **collectors:** intune.remediation_run_states — proactive-remediation per-device health (read-only beta) ([709be25](https://github.com/rknightion/graph2otel/commit/709be25f1435f0a899a75a0a6a56253ae49b29c0)), closes [#207](https://github.com/rknightion/graph2otel/issues/207)
* **collectors:** keep-gauges/suppress-twin guard + entra.risky_users blob ([#135](https://github.com/rknightion/graph2otel/issues/135)-C) ([f7c9739](https://github.com/rknightion/graph2otel/commit/f7c9739c5f477a09e1237a1aa8b18e30dee6fd09))
* **collectors:** M2 collector framework + Entra directory counts ([c9e9449](https://github.com/rknightion/graph2otel/commit/c9e94497c778edbb1c1d3ac908d1a3965f8d6821)), closes [#36](https://github.com/rknightion/graph2otel/issues/36)
* **collectors:** m365.sharepoint_settings — tenant SharePoint/OneDrive sharing posture ([171b0c4](https://github.com/rknightion/graph2otel/commit/171b0c40e792c4173e544b54f25d2dbd2895b2d4)), closes [#127](https://github.com/rknightion/graph2otel/issues/127)
* **collectors:** m365.storage — SharePoint + OneDrive storage capacity ([d40add3](https://github.com/rknightion/graph2otel/commit/d40add365f52a9d71a3ba52cad138f466e7f0699)), closes [#120](https://github.com/rknightion/graph2otel/issues/120)
* **collectors:** m365.teams — Teams inventory (ownerless, guests, membership) ([#121](https://github.com/rknightion/graph2otel/issues/121)) ([debb0e1](https://github.com/rknightion/graph2otel/commit/debb0e16d23226b276c36dc2c6c1d39bb8122de2))
* **collectors:** managed-identity sign-ins, update-policy summaries, 2 Defender tables ([#135](https://github.com/rknightion/graph2otel/issues/135), [#193](https://github.com/rknightion/graph2otel/issues/193), [#200](https://github.com/rknightion/graph2otel/issues/200)) ([2ac12bb](https://github.com/rknightion/graph2otel/commit/2ac12bbac0ad0e87abf828b78873e9066a1e3c93))
* **collectors:** mdca.discovery_parse — Cloud Discovery parse health ([#145](https://github.com/rknightion/graph2otel/issues/145)) ([e8ee309](https://github.com/rknightion/graph2otel/commit/e8ee30980c29ddc9b61f5e05878ddcc73fab7896))
* **collectors:** MGAL native histograms — request.duration + response.size ([#186](https://github.com/rknightion/graph2otel/issues/186)) ([c8f3d4a](https://github.com/rknightion/graph2otel/commit/c8f3d4a537cc9f7e4f7e4db884c9775efa17f5b2))
* **collectors:** noncompliant_settings — map SettingStatus code 5 -&gt; error ([a436064](https://github.com/rknightion/graph2otel/commit/a436064e8c64747dcbc3445cc8d97c7b4939e524))
* **collectors:** purview.ediscovery_cases — eDiscovery case inventory ([#102](https://github.com/rknightion/graph2otel/issues/102)) ([5d49f57](https://github.com/rknightion/graph2otel/commit/5d49f570a65ccca9c764b04866fb22d1642787a5))
* **collectors:** read three sign-in categories from blob, timestamped correctly ([180caf8](https://github.com/rknightion/graph2otel/commit/180caf87aa5c0988b9ffbff2d1b68a8ec9ec3758)), closes [#135](https://github.com/rknightion/graph2otel/issues/135)
* **collectors:** source graph|blob toggle + AuditLogs/ProvisioningLogs blob twins ([f9dfd2a](https://github.com/rknightion/graph2otel/commit/f9dfd2afee7e1b6818ff98d8001072c93aa1b2dc)), closes [#135](https://github.com/rknightion/graph2otel/issues/135)
* **collectors:** wire jobpipeline JobClient into WindowDeps ([#97](https://github.com/rknightion/graph2otel/issues/97)) ([e04eed7](https://github.com/rknightion/graph2otel/commit/e04eed7352a51281d5285f16cef6d5f44a14574c))
* **config:** blob_ingest.metric_recency_window gate key ([#128](https://github.com/rknightion/graph2otel/issues/128)) ([8371f4f](https://github.com/rknightion/graph2otel/commit/8371f4f2858f82a383c28ee4a4f81478b86f9e19))
* **config:** expand config surface for the collector framework ([0a88fb0](https://github.com/rknightion/graph2otel/commit/0a88fb04876313f878a5d46de4aa19be06cffdc0)), closes [#2](https://github.com/rknightion/graph2otel/issues/2)
* **config:** tenant-level exclude_self spanning blob + Graph transports ([#176](https://github.com/rknightion/graph2otel/issues/176)) ([66d55eb](https://github.com/rknightion/graph2otel/commit/66d55eb97f07e9d63bc02ed8daa24da1e1d71934))
* **dashboards:** add throttle/rate-limit panels to the self-obs dashboard ([6193d39](https://github.com/rknightion/graph2otel/commit/6193d39800473c111fdcf1ddfec972e34638cfe6)), closes [#29](https://github.com/rknightion/graph2otel/issues/29)
* **dashboards:** Grafana dashboards for Entra, Intune & self-observability (M6) ([f71c871](https://github.com/rknightion/graph2otel/commit/f71c871545189e7debb004ef51431d395f04a02a)), closes [#27](https://github.com/rknightion/graph2otel/issues/27) [#28](https://github.com/rknightion/graph2otel/issues/28) [#29](https://github.com/rknightion/graph2otel/issues/29)
* **defender.oauth_app:** OAuth-app posture on the hunting engine ([b4ed339](https://github.com/rknightion/graph2otel/commit/b4ed339ccd2530c64478cc5cf403f8c6c77aee31)), closes [#252](https://github.com/rknightion/graph2otel/issues/252)
* **defender:** advanced-hunting blob engine + deviceregistry ([#106](https://github.com/rknightion/graph2otel/issues/106)) ([51ffdac](https://github.com/rknightion/graph2otel/commit/51ffdac62fed9603a3b7737ec46faf4ed630bb40))
* **defender:** behavior layer + Teams message security — 4 blob containers read by nothing ([02d8e08](https://github.com/rknightion/graph2otel/commit/02d8e0845a928a211d335c5ebbd930437d8932d7)), closes [#241](https://github.com/rknightion/graph2otel/issues/241)
* **defender:** device_logon, device_info, email, alert_evidence ([#106](https://github.com/rknightion/graph2otel/issues/106)) ([26eaedf](https://github.com/rknightion/graph2otel/commit/26eaedf6ebe6e77a3352123a0ac1f25317b37030))
* **defender:** device_process, device_file, device_network, device_event ([#106](https://github.com/rknightion/graph2otel/issues/106)) ([75b9d5e](https://github.com/rknightion/graph2otel/commit/75b9d5e1407d324ef7796222e86bb190fa8caf0e))
* **defender:** DeviceTvm* posture — vulnerabilities, secure config, software inventory ([1f99aa6](https://github.com/rknightion/graph2otel/commit/1f99aa6990fd245dce7321bdc3167e03020d5b3c)), closes [#249](https://github.com/rknightion/graph2otel/issues/249)
* **defender:** emit identity_logon last_seen_for_user enrichment ([#106](https://github.com/rknightion/graph2otel/issues/106)) ([d2bfee2](https://github.com/rknightion/graph2otel/commit/d2bfee2ba876f395842a21e72d21a733e07d7385))
* **defender:** tenant allow/block list, the standing-holes-in-mail-security signal ([702a395](https://github.com/rknightion/graph2otel/commit/702a3958f35db0493de1a1711c6eb0e85b45054b)), closes [#250](https://github.com/rknightion/graph2otel/issues/250)
* **defender:** the 8 companion advanced-hunting tables ([#106](https://github.com/rknightion/graph2otel/issues/106)) ([363548b](https://github.com/rknightion/graph2otel/commit/363548b4d01cb8a670c35b38d5f118a3105dbe39))
* **entra.app_ownership:** ownerless apps + federated identity credentials ([1c4e405](https://github.com/rknightion/graph2otel/commit/1c4e4052651c75b4f8248b5f4ad48d9f4ae11535)), closes [#244](https://github.com/rknightion/graph2otel/issues/244)
* **entra.gsa:** Global Secure Access posture — [#130](https://github.com/rknightion/graph2otel/issues/130)'s deferral has fired ([27c2258](https://github.com/rknightion/graph2otel/commit/27c2258291e4e558e549c1a9e7bb9ceaa1e4d4c5)), closes [#239](https://github.com/rknightion/graph2otel/issues/239)
* **entra.pim_role_policies:** what it takes to activate a role — bounded requirement gauge + Warn twin ([46492cb](https://github.com/rknightion/graph2otel/commit/46492cbbf7710c17439d6daf305df38e76c56090)), closes [#242](https://github.com/rknightion/graph2otel/issues/242)
* **entra.tenant_policy:** CIS-shaped tenant posture switches as bounded 0/1 gauge + twin ([197ea8d](https://github.com/rknightion/graph2otel/commit/197ea8d1d16bfb109f5057055fb52d65d337a69e)), closes [#245](https://github.com/rknightion/graph2otel/issues/245)
* **entra:** emit the risk-detection fields that were on the wire and dropped ([c7864d6](https://github.com/rknightion/graph2otel/commit/c7864d66050e9d1bc4389f9cd23002ecc074a247)), closes [#159](https://github.com/rknightion/graph2otel/issues/159)
* **entra:** extract role_name, granted_scope, modified_property_names on directory_audits ([#190](https://github.com/rknightion/graph2otel/issues/190)) ([1d73fe7](https://github.com/rknightion/graph2otel/commit/1d73fe7f13de4d7f08d3bcf55b2bb32ed570b3ad))
* **exoclient:** add the Exchange Online admin API transport ([5b50d7d](https://github.com/rknightion/graph2otel/commit/5b50d7d1c10fcbab57c496bd606d3c098f92c39b)), closes [#233](https://github.com/rknightion/graph2otel/issues/233)
* **exoclient:** surface response truncation, and stop believing the nextLink ([268cd7d](https://github.com/rknightion/graph2otel/commit/268cd7d030e69f579769cfe8c25775420ceaef82)), closes [#254](https://github.com/rknightion/graph2otel/issues/254)
* **exo:** Exchange Online DKIM + Defender for Office 365 policy posture ([7ee6803](https://github.com/rknightion/graph2otel/commit/7ee6803f96ab4995bd0d4b0c41b9781785e48a5a))
* **graphclient:** 4xx/5xx self-observability counters ([#91](https://github.com/rknightion/graph2otel/issues/91)) ([07f829b](https://github.com/rknightion/graph2otel/commit/07f829b24befbd53a1a0b63569df6e13b91a5e67))
* **graphclient:** Graph client factory with re-attached Kiota middlewares ([408d3ba](https://github.com/rknightion/graph2otel/commit/408d3ba1e70ecf3f699e8dac8b2eed393cc55327)), closes [#4](https://github.com/rknightion/graph2otel/issues/4)
* **graphclient:** per-workload rate limiters + own backoff ([c578bb2](https://github.com/rknightion/graph2otel/commit/c578bb27a7aedc9e37de78abb4828087db85d6bc)), closes [#5](https://github.com/rknightion/graph2otel/issues/5)
* **helm:** Kubernetes Helm chart + wire chart publish into the release pipeline (M6 [#26](https://github.com/rknightion/graph2otel/issues/26)) ([271a4d8](https://github.com/rknightion/graph2otel/commit/271a4d88cda728bd9570741eb660e37ede390176))
* **hunt:** advanced-hunting query engine + HuntDeps, the 7th registration path ([c7180b9](https://github.com/rknightion/graph2otel/commit/c7180b911b904f69b63465eba4be297ec93aa0b7)), closes [#249](https://github.com/rknightion/graph2otel/issues/249)
* initial project scaffold ([7d182ad](https://github.com/rknightion/graph2otel/commit/7d182ad6b86a69941cb248e493c68444792aea7b)), closes [#1](https://github.com/rknightion/graph2otel/issues/1)
* **intune.devices:** widen $select — model, manufacturer, wiFiMacAddress, partnerReportedThreatState ([fd06d6a](https://github.com/rknightion/graph2otel/commit/fd06d6a15e3ef7ccf9c7144990d5354d6cff9636)), closes [#180](https://github.com/rknightion/graph2otel/issues/180)
* **intune.endpoint_analytics:** per-entity log twins on every sub-fetch, plus startup processes and device app health ([4a976fc](https://github.com/rknightion/graph2otel/commit/4a976fcaeb15710e446f63543b2de6918a8ab5c5))
* **intune.endpoint_analytics:** per-model score rollups, and the sixth score category nobody mapped ([45f0fe0](https://github.com/rknightion/graph2otel/commit/45f0fe027d63d69ba2ef7dfbea0e5c97b192ab2e)), closes [#194](https://github.com/rknightion/graph2otel/issues/194)
* **intune.hardware_inventory:** per-device hardware inventory over chunked $batch ([b85fc1b](https://github.com/rknightion/graph2otel/commit/b85fc1b939c0da923f1a362d44273f3cce2522f8)), closes [#199](https://github.com/rknightion/graph2otel/issues/199)
* **intune:** Managed Google Play bind health + Autopilot sync staleness ([9bd01ff](https://github.com/rknightion/graph2otel/commit/9bd01ff8e18ca49c15f24c1d3208dc38f666df7f)), closes [#248](https://github.com/rknightion/graph2otel/issues/248)
* **intune:** per-device log twin for endpoint_analytics device scores ([5b770e9](https://github.com/rknightion/graph2otel/commit/5b770e909fa217d33af618f8c489c372c287bb9e)), closes [#179](https://github.com/rknightion/graph2otel/issues/179)
* **intune:** reports-export + endpoint-analytics coverage, first wave ([#192](https://github.com/rknightion/graph2otel/issues/192)) ([35c4afa](https://github.com/rknightion/graph2otel/commit/35c4afa5a133b7d6e8fae62a42e3fd9b6fc6d647))
* **intune:** retire both app allow-lists, relying on the central limiter ([40d9e43](https://github.com/rknightion/graph2otel/commit/40d9e4349619d2b302534a5a76b0ddedf5615354)), closes [#235](https://github.com/rknightion/graph2otel/issues/235)
* **jobpipeline:** async job-poll collector engine mode ([#88](https://github.com/rknightion/graph2otel/issues/88)) ([6801985](https://github.com/rknightion/graph2otel/commit/68019851a16356a4e433da441bd3538d426e72b8))
* **license:** per-tenant license-tier detection + graceful degradation ([eb2a6a9](https://github.com/rknightion/graph2otel/commit/eb2a6a983ed5dbea39d307d611772e1aa264b2d7)), closes [#10](https://github.com/rknightion/graph2otel/issues/10)
* **logpipeline:** generic watermark poller for all WindowCollectors ([ed2d70a](https://github.com/rknightion/graph2otel/commit/ed2d70a286596dbced89e2e23eede94bb6ae434e)), closes [#13](https://github.com/rknightion/graph2otel/issues/13)
* **logpipeline:** window-collector registration seam for M3 ([a466fb7](https://github.com/rknightion/graph2otel/commit/a466fb70d52c943876659881a23721c5d488c5c4))
* **m365.exchange_audit_config:** report unified-audit-log ingestion state ([9b51997](https://github.com/rknightion/graph2otel/commit/9b5199780a77093f0096ce35d60896dcbc53f6d4))
* **m365.teams:** Teams installed apps (sideloaded + RSC) and channel census ([966483c](https://github.com/rknightion/graph2otel/commit/966483c86a6d0f2d43f4dfb328a94d1a1ba387e9)), closes [#247](https://github.com/rknightion/graph2otel/issues/247)
* **m365:** collect the unified audit log over the stable Management API ([98d5583](https://github.com/rknightion/graph2otel/commit/98d5583489d4eff00e30a91ac365c97c00b6c194))
* **m365:** emit user_principal_name on m365.activity, move the adapter into o365pipeline, document the second write-scope break ([0f57e1f](https://github.com/rknightion/graph2otel/commit/0f57e1f78f00bdb4c289fc106bad74371f981326)), closes [#100](https://github.com/rknightion/graph2otel/issues/100)
* **m365:** Exchange Online mail-flow connectors, the routing nobody watches ([2800ef4](https://github.com/rknightion/graph2otel/commit/2800ef4f3645f3d12ca2fa6e7464b60bba391cb0)), closes [#253](https://github.com/rknightion/graph2otel/issues/253)
* **m365:** Exchange transport rules, remote domains, mailboxes and org config ([85ae23f](https://github.com/rknightion/graph2otel/commit/85ae23f5b6fff9440821173e12355b87644bbb89)), closes [#250](https://github.com/rknightion/graph2otel/issues/250)
* **m365:** message-center collector ([#182](https://github.com/rknightion/graph2otel/issues/182)) ([66d3d62](https://github.com/rknightion/graph2otel/commit/66d3d6272051e73c39c1045cf9fd37938d928ae5))
* **m365:** per-message mail flow from the Exchange Online message trace ([0f9b5da](https://github.com/rknightion/graph2otel/commit/0f9b5daa315dbbf4719925d7214e4a7c84382ef1)), closes [#254](https://github.com/rknightion/graph2otel/issues/254)
* **m365:** service-health collector ([#119](https://github.com/rknightion/graph2otel/issues/119)) ([c581d13](https://github.com/rknightion/graph2otel/commit/c581d13cb16390a5473a877a1fc1f6999a8c59dd))
* **o365activity:** add the Office 365 Management Activity API client ([6b80308](https://github.com/rknightion/graph2otel/commit/6b80308db6180d7ea0e348687d219ed36f674470))
* **obs:** blob-category census — detect billed-but-unread diagnostic categories ([0018b32](https://github.com/rknightion/graph2otel/commit/0018b32c3dc8e1e1f9b946b8799e56cb6097aec5)), closes [#238](https://github.com/rknightion/graph2otel/issues/238)
* **ops:** dashboards-as-code — a catalogue that maintains itself, and a gate that proves coverage ([6ddaaf4](https://github.com/rknightion/graph2otel/commit/6ddaaf47a8dd9fac2a656e722786e23ac2e881c4))
* **ops:** fleet-parity wave 1 — release tooling, console tabs, file-secrets, helm/docs ([6312c02](https://github.com/rknightion/graph2otel/commit/6312c02f6e4231dabfae2e2c3c9e51c6d1c2a4ff)), closes [#209](https://github.com/rknightion/graph2otel/issues/209) [#210](https://github.com/rknightion/graph2otel/issues/210) [#211](https://github.com/rknightion/graph2otel/issues/211) [#212](https://github.com/rknightion/graph2otel/issues/212) [#213](https://github.com/rknightion/graph2otel/issues/213) [#214](https://github.com/rknightion/graph2otel/issues/214) [#215](https://github.com/rknightion/graph2otel/issues/215) [#216](https://github.com/rknightion/graph2otel/issues/216)
* **ops:** generate alert + recording rules from the signal catalogue + CI gate ([66b991d](https://github.com/rknightion/graph2otel/commit/66b991d7bc33363a92451f4826e74e3dbe25040e)), closes [#219](https://github.com/rknightion/graph2otel/issues/219)
* **ops:** Microsoft Graph beta drift canary ([f6a957a](https://github.com/rknightion/graph2otel/commit/f6a957a42fe407b1b021521aec30db806aaffb78)), closes [#220](https://github.com/rknightion/graph2otel/issues/220)
* **preflight:** graph2otel check permission-preflight subcommand ([fbdb72b](https://github.com/rknightion/graph2otel/commit/fbdb72bcbb79661be8a3713d5bc702ad4789697f)), closes [#11](https://github.com/rknightion/graph2otel/issues/11)
* **profiling:** optional Pyroscope continuous profiling ([9f0c9cb](https://github.com/rknightion/graph2otel/commit/9f0c9cbf6a551398e6239400217da70f25131d43))
* **purview.dlp_policies:** DLP policy inventory + enforcement mode ([93f5da5](https://github.com/rknightion/graph2otel/commit/93f5da561f842f57544b7c301f8d8121f0f400c5)), closes [#246](https://github.com/rknightion/graph2otel/issues/246)
* **pyroscope:** collect all profile types by default incl. goroutine-leak ([cf01fba](https://github.com/rknightion/graph2otel/commit/cf01fbadc89d19de408b41dc148e4cd607b8e946)), closes [#107](https://github.com/rknightion/graph2otel/issues/107)
* **scripts:** seed-diagnostic-data.py — re-light thin diagnostic containers on demand ([00e4a43](https://github.com/rknightion/graph2otel/commit/00e4a43226ba467e1b7373b316db0504736c8440))
* **scripts:** storage-report — per-container write-op breakdown ([16f0145](https://github.com/rknightion/graph2otel/commit/16f01459fc280a60852225d3e66136600f0f24c5))
* **scripts:** storage-report.py — estimated monthly cost per container ([1b18a56](https://github.com/rknightion/graph2otel/commit/1b18a56d106b4b83a3205a6f256cb29ad99d40a9))
* **scripts:** storage-report.py — per-container blob-storage sizing + growth tracking ([26c0d13](https://github.com/rknightion/graph2otel/commit/26c0d131cf81f309d473cf358d1f87a06a418afd))
* **scripts:** storage-report.py — what-if cost modelling knobs ([32b1e45](https://github.com/rknightion/graph2otel/commit/32b1e45d97c86191cb9a415080b86080082b1128))
* **telemetry:** active-series cap config + emit series.* self-obs ([#105](https://github.com/rknightion/graph2otel/issues/105)) ([0ab7ac5](https://github.com/rknightion/graph2otel/commit/0ab7ac534fd8b81e595a09ab0392938741b1c456))
* **telemetry:** add the ingest_transport provenance attribute and its stamping seam ([603cd69](https://github.com/rknightion/graph2otel/commit/603cd69f225a24a717e4f224428d6c49fed3d759)), closes [#141](https://github.com/rknightion/graph2otel/issues/141)
* **telemetry:** capture metric unit and aggregation kind in the signal goldens ([aedd01b](https://github.com/rknightion/graph2otel/commit/aedd01b4d8b36f0b26d34ff28ba0eaba644cdc90))
* **telemetry:** central per-metric cardinality limiter, replacing the SDK cap ([86c2cf7](https://github.com/rknightion/graph2otel/commit/86c2cf71c97021e6c4ab899920742b182db906dd))
* **telemetry:** classify every metric unit as additive or not, and gate it ([1e03ff3](https://github.com/rknightion/graph2otel/commit/1e03ff385eb2c87deebdb495a6baca99fd0c0d99)), closes [#235](https://github.com/rknightion/graph2otel/issues/235)
* **telemetry:** freeze the Emitter facade interface seam ([da4513d](https://github.com/rknightion/graph2otel/commit/da4513db6c058ccc5add2fc976e5f52bb7dc6f31))
* **telemetry:** OTLP provider + Emitter facade + in-memory recorder ([f372948](https://github.com/rknightion/graph2otel/commit/f3729482cf43313554c3152d85027eef314e802a)), closes [#8](https://github.com/rknightion/graph2otel/issues/8)
* **telemetry:** stamp ingest_transport on every emitted log record ([62c3850](https://github.com/rknightion/graph2otel/commit/62c385023b94e47d101e698c857a5b7fff1f85a9)), closes [#141](https://github.com/rknightion/graph2otel/issues/141)
* **telemetry:** stamp tenant_id on every domain signal - two tenants' metrics were the same series ([b0293c4](https://github.com/rknightion/graph2otel/commit/b0293c4b2c3e41c844178dec3aab74807717881e)), closes [#143](https://github.com/rknightion/graph2otel/issues/143) [#160](https://github.com/rknightion/graph2otel/issues/160)
* **test:** capture what every collector really emits, and fail on drift ([2bf2b37](https://github.com/rknightion/graph2otel/commit/2bf2b37c4b853d65827943007fb4a19b6356f993)), closes [#140](https://github.com/rknightion/graph2otel/issues/140)
* **test:** gate [#112](https://github.com/rknightion/graph2otel/issues/112) mechanically - no per-entity data on a metric label ([94f6ca9](https://github.com/rknightion/graph2otel/commit/94f6ca9ee4cc3ef54e00eee53e925448867503bd))
* **wirecheck:** report Microsoft API responses that contradict what we built against ([f08f994](https://github.com/rknightion/graph2otel/commit/f08f994f9ddd1c2f46f411a69560f077360ff272)), closes [#233](https://github.com/rknightion/graph2otel/issues/233)
* **wirecheck:** watch 14 assumed value sets across 9 collectors, all of them metric labels ([db50d00](https://github.com/rknightion/graph2otel/commit/db50d00c311e7da21ea91ef603e7ead56cdf1548)), closes [#234](https://github.com/rknightion/graph2otel/issues/234)
* **wirecheck:** watch entra.risky_agents' risk enums, reusing entra.risk's sets ([f1bc0db](https://github.com/rknightion/graph2otel/commit/f1bc0dbdc864cdfd4853d68033da6ae40f8dc688)), closes [#234](https://github.com/rknightion/graph2otel/issues/234)
* **wirecheck:** watch four more metric-label fields off their existing bucket maps ([f30e296](https://github.com/rknightion/graph2otel/commit/f30e2969b69ef5cca84290b0535061e3c5111d50)), closes [#234](https://github.com/rknightion/graph2otel/issues/234)
* **wirecheck:** watch the four raw-passthrough risk + sharing metric labels ([67f7fb9](https://github.com/rknightion/graph2otel/commit/67f7fb9b654baa6916396097ea74c289c3af51bf))
* **wirecheck:** watch the last five metric-label collectors from the beta CSDL ([c703629](https://github.com/rknightion/graph2otel/commit/c7036298942b88fc72f1a06e23815f8e57253386))


### Bug Fixes

* **checkpoint:** resume in-flight async jobs across restarts, make backfill configurable ([4ab4523](https://github.com/rknightion/graph2otel/commit/4ab452378ffdfdb623969c058ef5c6047a9b80b4)), closes [#118](https://github.com/rknightion/graph2otel/issues/118)
* **ci:** pin go-licenses to v1.6.0 for the Dockerfile notices bake ([765a590](https://github.com/rknightion/graph2otel/commit/765a590f33e32ef6e606707c1bcde1262b2b5d07))
* **collectors:** cap risk-detections page size at 500 ([d4d7966](https://github.com/rknightion/graph2otel/commit/d4d796632a58ffc52c959b0f9bc9eb046aa33740))
* **collectors:** correct consent $filter encoding and users stale count ([9604905](https://github.com/rknightion/graph2otel/commit/960490587187b80797252d8635f0aeba488c64fd))
* **collectors:** declare Reports.Read.All on entra.signin_activity ([fc0cfe5](https://github.com/rknightion/graph2otel/commit/fc0cfe5d12b1c741f33cf52ca2c431905c2f9204)), closes [#84](https://github.com/rknightion/graph2otel/issues/84)
* **collectors:** don't license-gate entra.service_principal_risk_detections ([#133](https://github.com/rknightion/graph2otel/issues/133)) ([66ae6d4](https://github.com/rknightion/graph2otel/commit/66ae6d4a6b9208ce1bb6b60d6706ba42f6d13c57))
* **collectors:** emit a log twin for risky users and service principals ([2c57fdd](https://github.com/rknightion/graph2otel/commit/2c57fdd6f506a9c3acc4c7f6c56f3a62ec7672e3)), closes [#110](https://github.com/rknightion/graph2otel/issues/110)
* **collectors:** emit a log twin for the Purview label catalogs ([f4ed32c](https://github.com/rknightion/graph2otel/commit/f4ed32cc0f20a84494515944158a05ca06cc209f)), closes [#111](https://github.com/rknightion/graph2otel/issues/111)
* **collectors:** emit log twins for the four Intune decode-and-drop collectors ([4b331b6](https://github.com/rknightion/graph2otel/commit/4b331b6a9e75a007438b4301de8fc337cb545252)), closes [#114](https://github.com/rknightion/graph2otel/issues/114)
* **collectors:** emit log twins for the six Entra decode-and-drop collectors ([b0b75ac](https://github.com/rknightion/graph2otel/commit/b0b75acfe8a3f015d620441dac5c6322cb7a1145)), closes [#114](https://github.com/rknightion/graph2otel/issues/114)
* **collectors:** enforce transport mutual-exclusion - camden shipped every non-interactive + service-principal sign-in twice ([7551f59](https://github.com/rknightion/graph2otel/commit/7551f591987a1948b66e7077a7593e4b1a74542d)), closes [#144](https://github.com/rknightion/graph2otel/issues/144)
* **collectors:** entra.risk emits the risky-SP gauge without WIP capability ([#133](https://github.com/rknightion/graph2otel/issues/133)) ([9d50c0b](https://github.com/rknightion/graph2otel/commit/9d50c0b5deca2674248cc7a3c47589a3ed35f31e))
* **collectors:** live-verify fixes — incidents $top, m365 beta, purview app-only ([#109](https://github.com/rknightion/graph2otel/issues/109)) ([5eef26d](https://github.com/rknightion/graph2otel/commit/5eef26d52aef46dbd5b94e5cf2f2debe3fd9182e))
* **dashboards:** both domain dashboards were 100% dead - 74 queries filtered on a label that does not exist ([59489eb](https://github.com/rknightion/graph2otel/commit/59489ebdecd43acab7b96b4671c4fd0a0381c5d9)), closes [#158](https://github.com/rknightion/graph2otel/issues/158)
* **dashboards:** correct metric names for OTLP-&gt;Prometheus normalization ([fc7238b](https://github.com/rknightion/graph2otel/commit/fc7238b7c2e7f7b214ca22939d47d4cf06c18b3a)), closes [#82](https://github.com/rknightion/graph2otel/issues/82)
* **engines:** empty dedupe id no longer poisons SeenIDs in job/log pipelines ([0d4bd53](https://github.com/rknightion/graph2otel/commit/0d4bd53bbc7ba91d4bcdbdd80bf6f31ed8a519f0)), closes [#262](https://github.com/rknightion/graph2otel/issues/262)
* **entra.secure_score:** emit the 234 per-control rows fetched and discarded every hour ([fd8cb41](https://github.com/rknightion/graph2otel/commit/fd8cb413887cf3823380b54ce5c7bd863f828144)), closes [#243](https://github.com/rknightion/graph2otel/issues/243)
* **entra:** map directoryaudits initiator_service_principal_id ([478c1a5](https://github.com/rknightion/graph2otel/commit/478c1a577288ae3df44e40d8b4f43bba6fc41bc8)), closes [#168](https://github.com/rknightion/graph2otel/issues/168)
* **entra:** provisioning emits service-principal attribution from the real object shape ([b3f38e5](https://github.com/rknightion/graph2otel/commit/b3f38e5c2f0d23ad94ad6feceaf6827b089da539)), closes [#167](https://github.com/rknightion/graph2otel/issues/167)
* **entra:** reconcile entra.risk gauge against deleted-items tombstones ([#155](https://github.com/rknightion/graph2otel/issues/155)) ([1df2370](https://github.com/rknightion/graph2otel/commit/1df2370b2baa4ecf7c8d1d3335a461ae975e0d50))
* **entra:** risk_type was a dead mapper line; emit MITRE techniques and isProcessing ([57ac365](https://github.com/rknightion/graph2otel/commit/57ac365e1748dad3219456770868d5566315f052))
* **entra:** securityincidents emits custom_tags/system_tags from the wire ([7870b38](https://github.com/rknightion/graph2otel/commit/7870b38539ace162d220e474157bf229ad241e37)), closes [#169](https://github.com/rknightion/graph2otel/issues/169)
* **exportjob:** omit select for reports that reject localized _loc columns ([6041bfc](https://github.com/rknightion/graph2otel/commit/6041bfc713a740f71d1616e3b1026c8b935b1d2c)), closes [#203](https://github.com/rknightion/graph2otel/issues/203)
* **intune.endpoint_analytics:** an omitted UXA score was published as a real zero ([9e2dc45](https://github.com/rknightion/graph2otel/commit/9e2dc453cadbb6d3914747acef60686e45d9c1ab))
* **intune.endpoint_analytics:** exclude the -1 "insufficient data" sentinel from timing and score histograms ([1577068](https://github.com/rknightion/graph2otel/commit/157706868026025c634abb63c47d4c151108bf2c)), closes [#224](https://github.com/rknightion/graph2otel/issues/224)
* **intune.endpoint_analytics:** twin every app-health row instead of dropping unlisted apps ([b9c594c](https://github.com/rknightion/graph2otel/commit/b9c594c9e6205ad7fc81470b1ec80244a7a9876f))
* **intune.settings_catalog:** baseline filter matched 1 of 7 security baselines ([c3d61d2](https://github.com/rknightion/graph2otel/commit/c3d61d296dba31c82732fa04e3af16e0754e7177)), closes [#223](https://github.com/rknightion/graph2otel/issues/223)
* **intune.settings_catalog:** security-baseline summary never worked — wrong path AND wrong field names ([15d2f16](https://github.com/rknightion/graph2otel/commit/15d2f1655a909a6c04fd2b449c8edce8fe97adeb)), closes [#222](https://github.com/rknightion/graph2otel/issues/222)
* **intune:** auditevents log Body renders displayName, not the null activity field ([a1cf204](https://github.com/rknightion/graph2otel/commit/a1cf20476a95b2fb4c42cd982e800b5986edeec8)), closes [#172](https://github.com/rknightion/graph2otel/issues/172)
* **intune:** decode export enum codes - platform=2 was iOS shipping as "windows", ProductStatus bucketed 100% of the fleet to other ([3cac762](https://github.com/rknightion/graph2otel/commit/3cac76271806c0537551d70a28b16cc1bebf3aa8)), closes [#142](https://github.com/rknightion/graph2otel/issues/142)
* **intune:** decode multi-flag productStatus instead of bucketing it ([e701bbd](https://github.com/rknightion/graph2otel/commit/e701bbd31427f7f1da34ce8bfde8395b5bca4da7)), closes [#150](https://github.com/rknightion/graph2otel/issues/150)
* **intune:** drop app_name from the app-install metric, add its missing log twin ([8765ea2](https://github.com/rknightion/graph2otel/commit/8765ea2e4e584ae7cd7b0d0d32b6234f3e90460a)), closes [#83](https://github.com/rknightion/graph2otel/issues/83)
* **intune:** emit id on intune.enrollment_failure logs ([00e8e6f](https://github.com/rknightion/graph2otel/commit/00e8e6f3e683cdeb53f5404de8acac1d10af37c8)), closes [#166](https://github.com/rknightion/graph2otel/issues/166)
* **intune:** endpoint_analytics called dead/wrong UXA endpoints ([#179](https://github.com/rknightion/graph2otel/issues/179)) ([e64f5a4](https://github.com/rknightion/graph2otel/commit/e64f5a4d0499f7e5ec2897fe528ac25cf14bc7c7))
* **intune:** malware log twin warned on every healthy device ([aae4e69](https://github.com/rknightion/graph2otel/commit/aae4e697f9b5169c3b5c6e016ead0dd9076ada13)), closes [#157](https://github.com/rknightion/graph2otel/issues/157)
* **intune:** scripts decodes runSummary/remediation counts at top level ([54489d6](https://github.com/rknightion/graph2otel/commit/54489d628415e8c598a29ef7bb4b48d42814d80e)), closes [#174](https://github.com/rknightion/graph2otel/issues/174)
* **jobpipeline:** adopt in-flight jobs on a cold checkpoint - `from` has two provenances and equality can never hold ([a14f34d](https://github.com/rknightion/graph2otel/commit/a14f34d890606d835c035c479528c71f8150c37d)), closes [#147](https://github.com/rknightion/graph2otel/issues/147)
* **m365.exchange_connectors:** outbound connectors are a different record shape, and six booleans were fabricated ([c2feef6](https://github.com/rknightion/graph2otel/commit/c2feef64a33b7b6bb2e92377a0afe0e60e702095)), closes [#253](https://github.com/rknightion/graph2otel/issues/253)
* **m365.storage:** fail the collector when all four usage reports fail ([07d6bb6](https://github.com/rknightion/graph2otel/commit/07d6bb6289c1fa14c2101da950f475e2a244a97c)), closes [#240](https://github.com/rknightion/graph2otel/issues/240)
* **m365:** rename user_principal_name to user_id on both audit signals - the name claimed a shape the value does not have ([fa3395f](https://github.com/rknightion/graph2otel/commit/fa3395f151f21f57eaaff45674b8d57cefd8f7f9)), closes [#163](https://github.com/rknightion/graph2otel/issues/163)
* **m365:** ship ExtendedProperties values - withholding them was [#110](https://github.com/rknightion/graph2otel/issues/110)'s error ([417f420](https://github.com/rknightion/graph2otel/commit/417f4208c7ac4baa352012bcb5e41d73e2739d3f))
* **m365:** unifiedaudit client_ip reads auditData.ClientIP ([2fe6b2c](https://github.com/rknightion/graph2otel/commit/2fe6b2c440ccb10e81e94a5fb860c57ba56ee605)), closes [#170](https://github.com/rknightion/graph2otel/issues/170)
* **m365:** user_id meant UserKey on one transport and UserId on the other ([5ea620e](https://github.com/rknightion/graph2otel/commit/5ea620eee691dd54f25b23c4d66de5ce23d8dbce)), closes [#151](https://github.com/rknightion/graph2otel/issues/151)
* **o365:** tolerate AF20024 - m365.activity failed on every tick live ([55e3999](https://github.com/rknightion/graph2otel/commit/55e39991c45fa863a74e71ef7881f57e7b558c86)), closes [#100](https://github.com/rknightion/graph2otel/issues/100)
* **obs:** route OTEL SDK errors through the app logger ([d06cb83](https://github.com/rknightion/graph2otel/commit/d06cb83fac730127c17036eb5408c4de23714b04)), closes [#231](https://github.com/rknightion/graph2otel/issues/231)
* persist checkpoints in the compose reference and fail fast when the dir is unwritable ([aad052d](https://github.com/rknightion/graph2otel/commit/aad052dc71d589f0451d338443b7b8cf57cd4b7e)), closes [#117](https://github.com/rknightion/graph2otel/issues/117)
* **purview:** a sensitivity-label 403 must fail the collector, and the declared scope was the wrong permission ([078b5de](https://github.com/rknightion/graph2otel/commit/078b5de045d6846ad7c77a373f8f3ce1d3e1c0b2)), closes [#126](https://github.com/rknightion/graph2otel/issues/126)
* **purview:** sensitivitylabels description reads toolTip ([0654039](https://github.com/rknightion/graph2otel/commit/0654039a09a8407568c86af4233568538a535a3c)), closes [#175](https://github.com/rknightion/graph2otel/issues/175)
* **release:** keep the chart README version badge in lockstep with release-please ([3967630](https://github.com/rknightion/graph2otel/commit/3967630343a73709c7ea109f7ead2795d724df8b))
* **release:** put each chart version badge on its own line for release-please ([be1e3e0](https://github.com/rknightion/graph2otel/commit/be1e3e0565793f7d26f8c550bdcdab241ffd1403))
* **release:** use shields query form so release-please can't eat the badge color ([22d0afa](https://github.com/rknightion/graph2otel/commit/22d0afa7027df2ee29cee391d8fb67e81387074d))
* **scripts:** measure AppendBlock ops instead of guessing — storage-report was 4.7x high ([fd1531e](https://github.com/rknightion/graph2otel/commit/fd1531e86817d14db80301aa7c2514c6a2c2d25e)), closes [#228](https://github.com/rknightion/graph2otel/issues/228)
* **syncerrors:** drop the opt-in/beta gate — it's a v1.0-stable, default-on collector ([2bcf98d](https://github.com/rknightion/graph2otel/commit/2bcf98d90417fe076198635041dabcd3c1ec5c72)), closes [#123](https://github.com/rknightion/graph2otel/issues/123)
* **telemetry:** drop service.version from the metrics resource ([#104](https://github.com/rknightion/graph2otel/issues/104)) ([519c002](https://github.com/rknightion/graph2otel/commit/519c00221919c41fc9bf6ef44abd8269ff07d52a))
* **telemetry:** GaugeSnapshot erased every other tenant's series ([3acbcc7](https://github.com/rknightion/graph2otel/commit/3acbcc73702d3e989aa9eaf7ac2bcb63fd23699d)), closes [#236](https://github.com/rknightion/graph2otel/issues/236)
* **telemetry:** relocate backdated log records — the backend silently drops them past ~4h ([9a3efc0](https://github.com/rknightion/graph2otel/commit/9a3efc04d79eb73f7334c80894b173308ec3450d)), closes [#226](https://github.com/rknightion/graph2otel/issues/226) [#230](https://github.com/rknightion/graph2otel/issues/230)
* **telemetry:** revert the backdate clamp — its premise was a measurement artifact ([65ce1ff](https://github.com/rknightion/graph2otel/commit/65ce1ff72dca921f9973888d7306eb14d352eda6))


### Performance

* **collectors:** poll entra.mfaregistration hourly, not every 15 minutes ([adc6df4](https://github.com/rknightion/graph2otel/commit/adc6df48ada4ff2e707afb2bb008a65275bc7660)), closes [#115](https://github.com/rknightion/graph2otel/issues/115)
* **collectors:** request odata.maxpagesize on full-collection walks ([#87](https://github.com/rknightion/graph2otel/issues/87)) ([ce7f6e9](https://github.com/rknightion/graph2otel/commit/ce7f6e94e89b8b269b071067b18a18f691419118))
* **collectors:** share the managedDevices fleet fetch across collectors ([#87](https://github.com/rknightion/graph2otel/issues/87)) ([c0b96b8](https://github.com/rknightion/graph2otel/commit/c0b96b8326c41d82a651348ac97c3b690109cba5))


### Refactoring

* **purview:** split labels into two packages so a signal can be attributed to its collector ([504d83b](https://github.com/rknightion/graph2otel/commit/504d83b7375844c032b1cfb8cf96f75d3a3da17a)), closes [#140](https://github.com/rknightion/graph2otel/issues/140)
* **telemetry:** single attribute-name registry + shared setStr, no-bare-literal gate ([edf715d](https://github.com/rknightion/graph2otel/commit/edf715d80893db424268df8c3f372d79e0fc2876)), closes [#161](https://github.com/rknightion/graph2otel/issues/161)
