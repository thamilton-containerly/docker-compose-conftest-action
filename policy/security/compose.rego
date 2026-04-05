package main

import rego.v1

deny contains msg if {
  some name, svc in services
  object.get(svc, "privileged", false) == true
  msg := sprintf("service %q must not run as privileged", [name])
}

deny contains msg if {
  some name, svc in services
  not valid_user(svc)
  msg := sprintf("service %q must set a non-root user", [name])
}

deny contains msg if {
  some name, svc in services
  caps := object.get(svc, "cap_add", [])
  some cap in caps
  dangerous_caps[upper(trim_space(sprintf("%v", [cap])))]
  msg := sprintf("service %q adds dangerous capability %q", [name, cap])
}

deny contains msg if {
  some name, svc in services
  not has_no_new_privileges(svc)
  msg := sprintf("service %q must enable no-new-privileges", [name])
}

deny contains msg if {
  some name, svc in services
  some vol in object.get(svc, "volumes", [])
  mount_targets_sensitive(vol)
  msg := sprintf("service %q mounts a sensitive host path: %v", [name, vol])
}
