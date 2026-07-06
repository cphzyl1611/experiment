# Run Plan Summary

- Total planned rows: 2375
- Phase 1 BASE_3VM executable rows: 468
- Phase 2 AD_LAB candidate rows: 180
- Phase 3 service-lab candidate rows: 352
- Manual review required rows: 1675

## Run Group Distribution
| run_group | action_count | ratio |
| --- | --- | --- |
| manual_or_skip | 1216 | 51.2% |
| phase1_base_3vm | 627 | 26.4% |
| phase2_ad_lab | 180 | 7.6% |
| phase3_service_lab | 352 | 14.8% |

## Skip Reason Distribution
| skip_reason | action_count | ratio |
| --- | --- | --- |
| destructive | 71 | 3.0% |
| missing_environment | 357 | 15.0% |
| none | 802 | 33.8% |
| unknown_needs_review | 834 | 35.1% |
| unsafe_credential_theft | 166 | 7.0% |
| unsafe_real_malware | 114 | 4.8% |
| unsupported_os | 31 | 1.3% |

## Phase Notes

- Phase 1 is limited to BASE_3VM rows marked EXECUTABLE_SAFE or SIMULATED_SAFE with SAFE_BENIGN/SAFE_SIMULATION.
- Phase 2 requires AD_LAB and remains blocked for real credential theft or destructive behavior.
- Phase 3 requires local dummy services only; no public C2 or external targets are allowed.
