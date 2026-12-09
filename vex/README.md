# VEX: đánh giá khả năng khai thác lỗ hổng

Đặt ở đây các tài liệu **OpenVEX** (`*.openvex.json`) cho lỗ hổng đã phân tích là không ảnh hưởng
(hoặc đã có biện pháp giảm thiểu). Pipeline dùng chúng ở mọi nơi:

| Nơi dùng | Tác dụng |
|---|---|
| `scan:*`, `verify:trivy` | Trivy `--vex`: lỗ hổng `not_affected` / `fixed` không còn trong báo cáo và không chặn promote |
| `release:evidence` | gộp thành `vex/vex.openvex.json` và chuyển sang CycloneDX VEX `vex/vex.cdx.json` trong bộ bằng chứng |
| `release:sign` | đính OpenVEX vào từng image (`cosign attest --type openvex`) |
| `devguard:upload` | gửi CycloneDX VEX lên DevGuard để lọc cảnh báo |

Thêm tuyên bố mới qua MR như mọi thay đổi khác: người duyệt MR là người chịu trách nhiệm cho đánh giá.

## Viết một tuyên bố

Chỉ thêm tài liệu VEX đã được review. Quy tắc:

- `vulnerability.name`: mã CVE/GHSA đúng như báo cáo Trivy.
- `products[].@id`: purl của image, dạng `pkg:oci/<image>?repository_url=<registry>/<project>/<image>`.
  Áp dụng cho mọi image chứa gói đó thì dùng thẳng purl của gói làm product (không cần `subcomponents`).
- `products[].subcomponents[].@id`: purl của gói bị ảnh hưởng (cột PkgIdentifier.PURL trong `trivy-<image>.json`,
  có thể bỏ phần `@version` để áp dụng cho mọi phiên bản).
- `status`: `not_affected`, `affected`, `fixed` hoặc `under_investigation`.
- `not_affected` bắt buộc có `justification` (một trong `component_not_present`, `vulnerable_code_not_present`,
  `vulnerable_code_not_in_execute_path`, `vulnerable_code_cannot_be_controlled_by_adversary`,
  `inline_mitigations_already_exist`) hoặc `impact_statement` giải thích lý do.

Kiểm tra trước khi đẩy:

```sh
trivy image --vex vex/<file>.openvex.json --severity HIGH,CRITICAL <image>
```
