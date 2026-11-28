# Test corpora

Where each fixture in this directory comes from.

| File | Origin |
|---|---|
| `android/plat_property_contexts` | Excerpt of AOSP `system/sepolicy` `private/property_contexts`, plus two malformed lines. AOSP's sepolicy is public domain (its `NOTICE`). |
| `android/plat_service_contexts` | Excerpt of AOSP `system/sepolicy` `private/service_contexts`, m4 conditionals left out. Public domain, as above. |
| `android/vendor_property_contexts` | Written for these tests. |
| `representative.fc`, `representative.expected` | 24 specs written for these tests, in the shapes found in the Fedora targeted, refpolicy and Android policies, and the lookups expected from them. |
| `sehash_inputs.fc`, `sehash_inputs.fc.local` | Written for these tests. |
| `typed_kinds.fc` | Written for these tests. |
| `typed_kinds.fc.bin`, `typed_kinds.v5.fc.bin` | `typed_kinds.fc` compiled to the v6 and v5 `file_contexts.bin` formats. |

`fetch_external.sh` downloads larger corpora into `external/`, which git
ignores: AOSP's `private/file_contexts` and `private/property_contexts`,
and a snapshot of the host's installed policy. They are not part of the
repository.
