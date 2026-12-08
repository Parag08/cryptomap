# Recorded certificate transparency answers

`example.org.json` is the answer of `https://crt.sh/?q=%25.example.org&output=json`, recorded once and reduced to one entry per distinct `common_name` / `name_value` pair (58 entries to 9). It is used by `internal/collector/external/ctlog` tests.

It was chosen because it holds the cases the cleaner must handle: a wildcard, an email address, and names outside the domain that share a certificate with it.
