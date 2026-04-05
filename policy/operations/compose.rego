package main

import rego.v1

warn contains msg if {
  some name, svc in services
  not has_healthcheck(svc)
  msg := sprintf("service %q should define a healthcheck", [name])
}

warn contains msg if {
  some name, svc in services
  not has_restart_policy(svc)
  msg := sprintf("service %q should define a restart policy", [name])
}

warn contains msg if {
  some name, svc in services
  not has_resource_controls(svc)
  msg := sprintf("service %q should define CPU/memory constraints", [name])
}

warn contains msg if {
  some name, svc in services
  not has_read_only_fs(svc)
  msg := sprintf("service %q should define read_only: true where feasible", [name])
}
