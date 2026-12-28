package compat

import "time"

type Operation struct {
	Method string
	Path   string
}

type routeRule struct {
	Operation
	timeout time.Duration
}

// releaseRoutes is the local v0.5.352 allowlist copied from the audited
// release fixture. Dynamic segments are matched without URL decoding.
var releaseRoutes = []routeRule{
	{Operation{"GET", "/v1/sys/version/check"}, time.Minute},
	{Operation{"GET", "/v1/sys/os"}, time.Minute},
	{Operation{"GET", "/v1/sys/utilization"}, time.Minute},
	{Operation{"GET", "/v1/sys/modules"}, time.Minute},
	{Operation{"GET", "/v1/sys/autoupdate"}, time.Minute},
	{Operation{"GET", "/v1/sys/stats/host"}, time.Minute},
	{Operation{"GET", "/v1/sys/packages"}, 5 * time.Minute},
	{Operation{"GET", "/v1/sys/packages/update/status"}, time.Minute},
	{Operation{"GET", "/v1/sys/docker/update/status"}, time.Minute},
	{Operation{"GET", "/v2/casaos/health/services"}, time.Minute},
	{Operation{"GET", "/v2/app_management/compose"}, time.Minute},
	{Operation{"GET", "/v2/app_management/web/appgrid"}, time.Minute},
	{Operation{"GET", "/v2/app_management/operations"}, time.Minute},
	{Operation{"GET", "/v2/app_management/compose/updates"}, 5 * time.Minute},
	{Operation{"GET", "/v2/app_management/compose/updates/run"}, time.Minute},
	{Operation{"GET", "/v2/app_management/compose/{id}/containers"}, time.Minute},
	{Operation{"GET", "/v2/app_management/compose/{id}/containers/stats"}, time.Minute},
	{Operation{"GET", "/v2/app_management/logs/apps"}, time.Minute},
	{Operation{"GET", "/v2/app_management/logs"}, time.Minute},
	{Operation{"GET", "/v2/app_management/logs/events"}, time.Minute},
	{Operation{"GET", "/v2/app_management/logs/export"}, 5 * time.Minute},
	{Operation{"GET", "/v2/app_management/backup/runs"}, time.Minute},
	{Operation{"GET", "/v2/app_management/backup/schedules"}, time.Minute},
	{Operation{"GET", "/v2/app_management/backup/verifications"}, time.Minute},
	{Operation{"GET", "/v2/app_management/backup/verification-schedule"}, time.Minute},
	{Operation{"GET", "/v2/app_management/backup/destinations/{id}/restic"}, time.Minute},
	{Operation{"GET", "/v2/virt_management/vms"}, time.Minute},
	{Operation{"POST", "/v1/sys/update"}, time.Minute},
	{Operation{"POST", "/v1/sys/packages/update"}, time.Minute},
	{Operation{"POST", "/v2/app_management/compose/updates"}, time.Minute},
	{Operation{"POST", "/v2/app_management/apps/{id}/install"}, 5 * time.Minute},
	{Operation{"POST", "/v2/app_management/image-updates"}, 5 * time.Minute},
	{Operation{"POST", "/v2/virt_management/vms/{id}/{action}"}, time.Minute},
	{Operation{"POST", "/v2/app_management/backup/schedules/run"}, time.Minute},
	{Operation{"POST", "/v2/app_management/backup/verifications"}, time.Minute},
	{Operation{"POST", "/v2/app_management/backup/verifications/{id}/cancel"}, time.Minute},
	{Operation{"POST", "/v2/app_management/backup/destinations/{id}/restic/check"}, time.Minute},
	{Operation{"PUT", "/v1/sys/state/restart"}, time.Minute},
	{Operation{"PUT", "/v1/sys/state/off"}, time.Minute},
	{Operation{"PUT", "/v2/app_management/compose/{id}/status"}, time.Minute},
	{Operation{"PUT", "/v2/app_management/backup/verification-schedule"}, time.Minute},
	{Operation{"PATCH", "/v2/app_management/compose/{id}"}, time.Minute},
}
