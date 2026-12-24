package wwap

import "slices"

// The bodies of section 9.1 as whole objects: their members, their files and what
// their members say about each other. The records inside are checked on their own.

// closeReply is the one reply in which answer and content are always null.
const closeReply = "close"

// CheckBody checks the body of a message of WIR-043. reply says that it is the
// answer to the operation. For an error object isError is true, and code is empty
// when this version does not know the code (WIR-046).
func CheckBody(operation string, reply bool, v map[string]any) (code string, isError bool, err error) {
	if !reply {
		if err := CheckForm("body."+operation, v); err != nil {
			return "", false, err
		}
		if s, ok := v["input"].(string); ok {
			if _, err := B64Decode(s); err != nil {
				return "", false, err
			}
		}
		return "", false, checkObjects(v, nil)
	}
	if _, ok := v["code"]; ok {
		code, err = readProblem(v)
		return code, err == nil, err
	}
	if err := CheckForm("body."+operation+"-reply", v); err != nil {
		return "", false, err
	}
	if operation == "quote" {
		return "", false, checkObjects(v, listedFiles(v))
	}
	if err := checkObjects(v, nil); err != nil {
		return "", false, err
	}
	if _, ok := v["operation"]; ok {
		return "", false, checkOutcome(operation, v)
	}
	return "", false, nil
}

// readProblem reads an error object, WIR-046. Members that it does not name are
// ignored, and a code that is not registered counts like no readable reply.
func readProblem(v map[string]any) (string, error) {
	if x, ok := v["operation_key"]; ok {
		id := &walker{doc: coreURN, f: &found{}}
		if msg := id.validate(schemaDocs()[coreURN]["identifier"].(map[string]any), x, "$.operation_key"); msg != "" {
			return "", fail(Malformed, "%s", msg)
		}
	}
	if x, ok := v["provider_time"]; ok {
		if _, err := ParseInstant(str(x)); err != nil {
			return "", err
		}
	}
	_, typ := v["type"].(string)
	_, title := v["title"].(string)
	_, status := v["status"].(int64)
	code, named := v["code"].(string)
	missing, wait := true, true
	if x, ok := v["missing"]; ok {
		l, isList := x.([]any)
		missing = isList && !slices.ContainsFunc(l, func(y any) bool { _, ok := y.(string); return !ok })
	}
	if x, ok := v["retry_after_seconds"]; ok {
		n, isNumber := x.(int64)
		wait = isNumber && n >= 0
	}
	if !typ || !title || !status || !named || !missing || !wait {
		return "", fail(Malformed, "not an error object")
	}
	if _, known := reg().errors[code]; !known {
		return "", nil
	}
	return code, nil
}

// checkObjects checks the files of a message: each one is named by a record of the
// same message, and none that has to be there is missing (WIR-030, WIR-043).
func checkObjects(v map[string]any, needed []string) error {
	list, _ := v["objects"].([]any)
	files := map[string]bool{}
	for _, x := range list {
		b, err := B64Decode(x.(string))
		if err != nil {
			return err
		}
		files[RawDigest(b)] = true
	}
	for _, d := range needed {
		if !files[d] {
			return fail(BindingMismatch, "the bytes of a listed document are missing")
		}
	}
	if len(files) == 0 {
		return nil
	}
	for name, x := range v {
		if name != "objects" && name != "evidence" {
			forgetNamed(x, files)
		}
	}
	if len(files) > 0 {
		return fail(BindingMismatch, "an object that no record of the message names")
	}
	return nil
}

// forgetNamed removes every digest that stands somewhere in v.
func forgetNamed(v any, files map[string]bool) {
	switch x := v.(type) {
	case string:
		delete(files, x)
	case []any:
		for _, y := range x {
			forgetNamed(y, files)
		}
	case map[string]any:
		for _, y := range x {
			forgetNamed(y, files)
		}
	}
}

// listedFiles are the digests of the files that come with a quote: its documents
// and the goods of its order (WIR-030).
func listedFiles(v map[string]any) []string {
	var out []string
	add := func(content any) {
		if d, ok := obj(content)["digest"].(string); ok {
			out = append(out, d)
		}
	}
	docs, _ := obj(obj(v["record"])["terms"])["documents"].([]any)
	for _, d := range docs {
		add(obj(d)["content"])
	}
	with, _ := v["with"].([]any)
	for _, r := range with {
		if obj(r)["type"] == "wwap.order" {
			add(obj(r)["goods"])
		}
	}
	return out
}

// checkOutcome compares the members of the reply to Accept, Lookup and Close.
func checkOutcome(operation string, v map[string]any) error {
	op, answer := obj(v["operation"]), v["answer"]
	if operation == closeReply && (answer != nil || v["content"] != nil) {
		return fail(Malformed, "the reply to a close has neither an answer nor its content")
	}
	if op == nil && v["receipt"] == nil {
		return fail(Malformed, "neither an operation nor a receipt")
	}
	if answer == nil {
		if v["content"] != nil {
			return fail(BindingMismatch, "content without an answer")
		}
		return nil
	}
	// WIR-050: an answer needs an operation in state ready that names it.
	d, err := RecordDigest(obj(answer))
	if err != nil {
		return err
	}
	if op == nil || op["state"] != "ready" || op["answer_digest"] != any(d) {
		return fail(BindingMismatch, "the operation does not name this answer")
	}
	return nil
}
