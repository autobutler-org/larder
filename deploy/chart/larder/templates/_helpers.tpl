{{/* Short enough for the suffixes the templates add. */}}
{{- define "larder.name" -}}
{{- $name := ternary .Release.Name (printf "%s-larder" .Release.Name) (contains "larder" .Release.Name) -}}
{{- $name | trunc 50 | trimSuffix "-" -}}
{{- end -}}

{{/* Never change these: a Deployment's selector is immutable. */}}
{{- define "larder.selector" -}}
app.kubernetes.io/name: larder
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "larder.labels" -}}
{{ include "larder.selector" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "larder.image" -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end -}}

{{/* larder checks the rest itself. These are what the chart cannot guess. */}}
{{- define "larder.files" -}}
{{- $config := deepCopy .Values.config -}}
{{- if or $config.listen $config.tls -}}
{{- fail "config.listen and config.tls are set by the chart; use service.port and tls.secretName" -}}
{{- end -}}
{{- if not $config.public_url -}}
{{- fail "config.public_url is required: the https address clients use, such as https://larder.example.com" -}}
{{- end -}}
{{- $storage := $config.storage | default dict -}}
{{- if not (and $storage.endpoint $storage.bucket) -}}
{{- fail "config.storage.endpoint and config.storage.bucket are required: the address of an S3-compatible service and a bucket only larder uses" -}}
{{- end -}}
{{- $oci := $config.oci | default dict -}}
{{- if not (or $oci.upstreams $oci.hosted (($config.npm).url) (($config.pub).url) $config.go) -}}
{{- fail "there is nothing to serve: set config.oci.upstreams, config.oci.hosted, config.npm, config.go or config.pub" -}}
{{- end -}}
{{- $gate := $config.age_gate | default dict -}}
{{- if $gate.exceptions_file -}}
{{- fail "config.age_gate.exceptions_file is set by the chart; put the entries in exceptions" -}}
{{- end -}}
{{- $_ := set $config "listen" ":8443" -}}
{{- $_ := set $config "tls" (dict "cert_file" "/etc/larder/tls/tls.crt" "key_file" "/etc/larder/tls/tls.key") -}}
{{- $_ := set $config "age_gate" (set $gate "exceptions_file" "/etc/larder/exceptions.yaml") -}}
larder.yaml: |
  {{- toYaml $config | nindent 2 }}
exceptions.yaml: |
  {{- toYaml .Values.exceptions | nindent 2 }}
{{- end -}}

{{- define "larder.podSecurity" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
fsGroup: 65532
seccompProfile: {type: RuntimeDefault}
{{- end -}}

{{- define "larder.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities: {drop: [ALL]}
{{- end -}}

{{/* The files of the configuration keep the paths the command line expects. */}}
{{- define "larder.mounts" -}}
- {name: config, mountPath: /etc/larder/larder.yaml, subPath: larder.yaml, readOnly: true}
- {name: config, mountPath: /etc/larder/exceptions.yaml, subPath: exceptions.yaml, readOnly: true}
{{- range $i, $name := .Values.secrets }}
- {name: secret-{{ $i }}, mountPath: /etc/larder/secrets/{{ $name }}, readOnly: true}
{{- end }}
{{- end -}}

{{- define "larder.volumes" -}}
{{- range $i, $name := .Values.secrets }}
- name: secret-{{ $i }}
  secret: {secretName: {{ $name }}, defaultMode: 0440}
{{- end }}
{{- end -}}

{{- define "larder.metricsPort" -}}
{{- if eq (toString .Values.env.OTEL_METRICS_EXPORTER) "prometheus" -}}
{{ .Values.env.OTEL_EXPORTER_PROMETHEUS_PORT | default 9464 }}
{{- end -}}
{{- end -}}
