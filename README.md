# Cluster Worker

Worker độc lập Claim/Record qua `workercontract` của Control Plane và GET/CREATE KubeBlocks Cluster qua adapter. IAM và quota vẫn thuộc Control Plane. Bản Worker trong Control Plane và chart hiện hữu chưa được thay thế; không chạy song song hai writer hoặc chuyển chart chỉ vì binary này build được.

## Build độc lập

Worker ghim `github.com/solution156/dbaas-control-plane` tại phiên bản theo commit `96760e2391ea`, với checksum trong `go.sum`. Đây là pseudo-version bất biến của Go, không phải một bản release có tag. Không cần checkout Control Plane cạnh Worker, `go.work` hay `replace` local. Chuẩn bị Go 1.26.11 và module cache đã kiểm checksum trước khi build offline:

```sh
export GOWORK=off GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOENV=off
unset GO111MODULE
go mod verify
go test -mod=readonly -race -count=1 ./...
CGO_ENABLED=0 go build -mod=readonly -trimpath -o /path/to/scratch/worker ./cmd/worker
```

Tests HTTP cần loopback; có thể chạy trong network namespace cô lập chỉ bật `lo`. Test race cần CGO, còn build `CGO_ENABLED=0` tránh phụ thuộc dynamic loader trong runtime tối giản. `go version -m /path/to/scratch/worker` cho biết phiên bản module thực sự được nhúng. Không tắt kiểm checksum khi chuẩn bị cache từ nguồn ngoài; build offline dùng `go.sum` và `go mod verify`.

## Giới hạn kết nối

Worker kiểm TLS tới Kubernetes API và gắn tham chiếu certificate theo instance cho profile hỗ trợ. Nó **không** kiểm chứng ứng dụng đã đăng nhập, ghi hoặc đọc dữ liệu qua PostgreSQL TLS. `operator_ready` không đồng nghĩa `connection_verified`. Không đưa mật khẩu vào descriptor hay log, và không coi fixture cục bộ là nghiệm thu Talos hoặc quyền chạy production.
