# MFT File Inventory

A single-file C# scanner that reads the NTFS Master File Table directly and writes a full file inventory of a Windows volume as gzipped JSON, plus the DuckDB queries that read the snapshots. No directory walk, no agent, no daemon. Elevated privileges only; the scanner installs nothing and leaves one artifact and one printed summary.

This is the scanner behind a Field Note on reading the table NTFS already keeps: <https://pshumov.dev/blog/mft-file-inventory/>.

Measured on real volumes: 832,774 files and 5,742 executables in 25 seconds as SYSTEM on a server through a remote execution channel, and 2.1 million files in 5 seconds on a workstation. Exporting 2.6 million records to gzipped JSON took about 4.4 seconds to parse and about 15.7 seconds to write, at about 29 bytes per record compressed.

## What it does

`mftinv.cs` opens a volume as a raw device, reads record 0 to find the table's extents, and walks every record in order. For each record that is in use and yields a name it emits one JSON line with short keys and epoch seconds. Two timestamp families are kept, the standard-information times and the file-name times, so a file whose clocks disagree is visible. Every row is keyed by the record number and the sequence number, so a reused record slot is never mistaken for the same file.

| Key | Meaning |
|---|---|
| `frn`, `sq` | record number and sequence number |
| `dir` | 1 for a directory |
| `pf`, `ps` | parent record number and parent sequence number |
| `p` | full path |
| `orph`, `ads`, `rp`, `base` | optional: orphaned parent chain, first named data stream, reparse tag, base record of an attribute-list child |
| `sz`, `al` | logical and allocated size |
| `c`, `m`, `a` | standard-information times |
| `fc`, `fm`, `fa` | file-name times |
| `at` | attribute flags |
| `rs` | 1 when the unnamed data attribute is resident |

## Build and run

Compile with the inbox C# compiler on any Windows machine. The file is C# 5 and needs no packages.

```powershell
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /optimize+ /out:mftinv.exe mftinv.cs
```

Scan mode prints a summary and writes nothing. Export mode writes one gzipped JSONL file and prints the record count and the file's SHA-256.

```powershell
# elevated shell
.\mftinv.exe C:
.\mftinv.exe C: C:\temp\host-c.jsonl.gz
```

The summary stays under 4 KB, so it fits a remote execution channel's stdout cap, and the artifact goes out by whatever bulk path that channel offers. Validate the artifact before parsing it: the SHA-256 must match the summary, then every line must parse and the line count must equal the record count.

## Queries

`queries/inventory.sql` holds the DuckDB queries over a directory of snapshots: a generation as a view with `read_json_auto`, a path prefix with `starts_with`, executables outside the usual program directories with attribute-list children deduplicated, files whose two timestamp families disagree, a delta between two snapshots keyed on record number plus sequence number, and executables per top-level directory.

One rule matters more than the rest. `LIKE` treats backslash as its escape character, so a pattern built for a Windows path returns nothing without an error. Prefix predicates use `starts_with`.

## Tests

`tests/smoke.ps1` compiles the scanner, runs it against the runner's own drive in both modes, and checks that the artifact's line count equals the record count in the summary, that its SHA-256 matches the summary, and that every line parses as JSON. CI runs it on `windows-latest` and compiles the file with the Mono compiler on `ubuntu-latest`.

## Limits

- Reads the table only: a file that ran and was then deleted leaves no record. The AmCache hive is the complement for execution history.
- No content hash. A copy is identified by path and size.
- Unknown attribute types are skipped without a note.
- Windows only. The scanner uses volume control codes through the Windows API.
- The raw read needs an elevated token with the backup privilege.

## License

MIT.
