package didcore

// contextStrings returns the strings of an @context, for a type that holds only
// import; one call site, so the copy is a line, not a package.
func contextStrings(v interface{}) []string {
	list, isList := v.([]interface{})
	if !isList {
		if s, isString := v.(string); isString {
			return []string{s}
		}
		return nil
	}
	strs := make([]string, 0, len(list))
	for _, e := range list {
		if s, isString := e.(string); isString {
			strs = append(strs, s)
		}
	}
	return strs
}
