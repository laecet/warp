{{- define "warp.name" -}}
{{- .Chart.Name }}
{{- end }}

{{- define "warp.fullname" -}}
{{- if contains .Chart.Name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}

{{/* The auth service's workload, Service and ServiceAccount, in mode cluster. */}}
{{- define "warp.authName" -}}
{{ include "warp.fullname" . }}-auth
{{- end }}

{{/* The proxies' workload, ConfigMap and ServiceAccount, in mode cluster; the Service in front of them is the release itself. */}}
{{- define "warp.proxyName" -}}
{{ include "warp.fullname" . }}-proxy
{{- end }}

{{/* The ConfigMap the auth service writes its host CA into, for the proxies. */}}
{{- define "warp.caConfigMap" -}}
{{ include "warp.fullname" . }}-ca
{{- end }}

{{/* The kubernetes join token admitting the proxies' service account. */}}
{{- define "warp.proxyToken" -}}
{{ include "warp.fullname" . }}-proxy
{{- end }}

{{- define "warp.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
app.kubernetes.io/name: {{ include "warp.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
warp.dev/mode: {{ .Values.mode }}
{{- end }}

{{- define "warp.selectorLabels" -}}
app.kubernetes.io/name: {{ include "warp.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/* Selector for the proxies, in mode cluster. */}}
{{- define "warp.proxySelectorLabels" -}}
{{ include "warp.selectorLabels" . }}
app.kubernetes.io/component: proxy
{{- end }}

{{/* Selector for the auth pod, in mode cluster. */}}
{{- define "warp.authSelectorLabels" -}}
{{ include "warp.selectorLabels" . }}
app.kubernetes.io/component: auth
{{- end }}

{{- define "warp.image" -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end }}

{{- define "warp.kubeEntry" -}}
{{- if .inCluster }}
- name: {{ .name | default "in-cluster" }}
  in_cluster: true
  labels: {{ .labels | toJson }}
{{- end }}
{{- end }}

{{- define "warp.publicUrl" -}}
{{- if .Values.proxy.publicUrl -}}
{{ .Values.proxy.publicUrl }}
{{- else if eq (int .Values.service.port) 443 -}}
https://{{ .Values.proxy.publicHostname }}
{{- else -}}
https://{{ .Values.proxy.publicHostname }}:{{ .Values.service.port }}
{{- end -}}
{{- end -}}

{{/* Where the auth pod's agent reaches the proxies: the Service, inside the cluster. */}}
{{- define "warp.proxyServiceUrl" -}}
{{- if eq (int .Values.service.port) 443 -}}
https://{{ include "warp.fullname" . }}.{{ .Release.Namespace }}.svc
{{- else -}}
https://{{ include "warp.fullname" . }}.{{ .Release.Namespace }}.svc:{{ .Values.service.port }}
{{- end -}}
{{- end -}}

{{/* Where the proxies reach the auth service. */}}
{{- define "warp.authServiceUrl" -}}
https://{{ include "warp.authName" . }}.{{ .Release.Namespace }}.svc:{{ (split ":" .Values.auth.listen)._1 }}
{{- end -}}

{{/* Apps as the agent configuration lists them. */}}
{{- define "warp.appEntries" -}}
{{- range . }}
- name: {{ .name }}
  uri: {{ .uri }}
  {{- if .publicAddr }}
  public_addr: {{ .publicAddr }}
  {{- end }}
  labels: {{ .labels | default dict | toJson }}
{{- end }}
{{- end }}
