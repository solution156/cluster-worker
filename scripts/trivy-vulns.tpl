{{- /* Mỗi lỗ hổng một dòng, tách bằng tab: mức, mã, gói, bản đang cài, bản vá (- nếu chưa có). Dùng cho log CI. */ -}}
{{- range . }}{{- range .Vulnerabilities }}{{ .Severity }}	{{ .VulnerabilityID }}	{{ .PkgName }}	{{ .InstalledVersion }}	{{ if .FixedVersion }}{{ .FixedVersion }}{{ else }}-{{ end }}
{{ end }}{{- end }}
