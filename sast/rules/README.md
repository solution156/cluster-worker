# Rule Opengrep riêng của dự án đích

Đặt rule tự viết ở đây (file `.yaml` có khóa `rules`, kèm file mã mẫu cùng tên để test). Thư mục luôn được
`scripts/opengrep_scan.py` nạp. Rule lỗi cú pháp làm job `sast:opengrep` dừng, kiểm tra trước bằng:

```sh
opengrep scan --test sast/rules
```
