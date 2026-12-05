package winproxy

// INTERNET_PER_CONN_OPTIONW's union is eight bytes even on x86 because it
// also contains a FILETIME. The upper DWORD is unused for flags or a pointer.
type internetConnOption struct {
	option uint32
	value  uintptr
	_      uint32
}
