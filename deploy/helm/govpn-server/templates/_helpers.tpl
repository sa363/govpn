{{- define "govpn.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "govpn.fullname" -}}
{{- printf "%s-%s" .Release.Name (include "govpn.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "govpn.labels" -}}
app.kubernetes.io/name: {{ include "govpn.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "govpn.selectorLabels" -}}
app.kubernetes.io/name: {{ include "govpn.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
