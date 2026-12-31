package terraform.lib

import future.keywords.in
import future.keywords.if

# Support both single-file HCL2 evaluation (input is an object) and
# per-module `conftest --combine` evaluation (input is an array of {path, contents}).
input_docs := [input] if {
	is_object(input)
}

input_docs := [entry.contents |
	some entry in input
	is_object(entry.contents)
] if {
	is_array(input)
}

resources_of_type(rtype) := {name: as_single(body) |
	some doc in input_docs
	some name, body in object.get(object.get(doc, "resource", {}), rtype, {})
}

as_single(x) := x[0] if {
	is_array(x)
	count(x) > 0
}

as_single(x) := x if {
	not is_array(x)
}

as_array(x) := x if {
	is_array(x)
}

as_array(x) := [x] if {
	is_object(x)
}

as_array(x) := [] if {
	not is_array(x)
	not is_object(x)
}

is_json_object(raw) if {
	is_string(raw)
	startswith(trim_space(raw), "{")
}

is_json_array(raw) if {
	is_string(raw)
	startswith(trim_space(raw), "[")
}
