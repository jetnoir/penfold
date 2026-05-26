#!/usr/bin/env python3
"""
harness_gen.py — Mk II pipeline priority 3 tool.

Originally tools/02_harness/harness_gen.py from the Security_Research campaign,
extracted 2026-05-26 for penfold v0.1.0.

Generate a *_verify.c skeleton for a new bug investigation. Replaces the
~80-line boilerplate that every harness has in common (includes, struct
typedefs, LLVMFuzzerTestOneInput wrapper, optional standalone main, ASAN
build comment). The researcher fills in the bug-specific bit:

  1. The suspect function body (or its essential lines)
  2. The wire-format struct definitions for the daemon
  3. The corpus generator (what bytes to feed)

Across the 17 hand-written harnesses in papers/paper2_prototype/, the
boilerplate-to-bug-specific ratio is roughly 90:10. This tool generates
the boilerplate; researcher writes the 10%.

USAGE

  # Minimum:
  python3 harness_gen.py \\
      --bug-id LDPD-003 \\
      --target-fn ldp_some_parser \\
      --daemon ldpd \\
      --output ldpd_some_parser_verify.c

  # With more context:
  python3 harness_gen.py \\
      --bug-id OSPF6D-004 \\
      --target-fn lsa_validate \\
      --daemon ospf6d \\
      --source-file usr.sbin/ospf6d/rde_lsdb.c \\
      --suspect-line 287 \\
      --buf-type 'union ldpd_addr' \\
      --buf-size 16 \\
      --oob-size 16 \\
      --notes "OOB read into adjacent stack" \\
      --standalone \\
      --output /path/to/output.c

OUTPUT

  A *_verify.c file with:
    - License header citing the bug ID and daemon
    - #include block
    - Forward declarations for daemon structs (TODO: researcher fills in)
    - The target function body (TODO: pasted from source)
    - LLVMFuzzerTestOneInput entry point (configurable)
    - Optional #ifdef STANDALONE main() for direct repro
    - Build instructions in a trailing comment block

  The output is ready to: `clang -O0 -g -fsanitize=address,undefined -o /tmp/v file.c`
  ... after the researcher fills in the TODOs.

DESIGN

  This intentionally does not try to be a smart code generator. Auto-
  generating correct struct definitions or function bodies from source
  is a separate (much harder) problem. The tool's job is the mechanical
  boilerplate — file layout, include orthography, ASAN flags, the
  LLVMFuzzerTestOneInput contract, the trailing-build-comment block.

  Researcher fills in: struct decls, the function body under test, and
  the per-iteration input shaping (whatever turns raw bytes from the
  fuzzer into a well-formed-enough call into the target).
"""

import argparse
import datetime
import os
import sys
import textwrap


SKELETON = """\
/*
 * {bug_id}_{target_fn}_verify.c
 *
 * ASAN+UBSAN harness for {bug_id} ({daemon}).
 *
 * Target: {target_fn}{source_info}
 * Generated: {date}{notes_block}
 *
 * BUILD:
 *   clang -O0 -g -fsanitize=address,undefined -fno-sanitize-recover=all \\
 *         -o /tmp/{bug_id_lower}_verify {bug_id_lower}_{target_fn}_verify.c
 *
 * STANDALONE REPRO:
 *   /tmp/{bug_id_lower}_verify <payload-file>
 *
 * LIBFUZZER:
 *   clang -O0 -g -fsanitize=fuzzer,address,undefined \\
 *         -o /tmp/{bug_id_lower}_fuzz {bug_id_lower}_{target_fn}_verify.c
 *   /tmp/{bug_id_lower}_fuzz -max_len=4096 -runs=10000000
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stddef.h>
#include <unistd.h>
#include <errno.h>
#include <arpa/inet.h>
#include <netinet/in.h>

/* ---------------------------------------------------------------------------
 * TODO: paste / port the daemon's struct definitions the target function
 *       depends on. Strip anything that is not transitively referenced from
 *       the target. Keep wire-format structs verbatim from the source so
 *       memcpy / sizeof / offsetof semantics match the real binary.
 * --------------------------------------------------------------------------- */

/* Example placeholder — replace: */
/*
struct {daemon}_msg {{
    uint8_t  type;
    uint16_t len;
    uint8_t  payload[];
}};
*/

/* ---------------------------------------------------------------------------
 * TODO: paste the target function body verbatim from {source_path_hint}.
 *       Mark the suspect line with a /* SUSPECT */ comment so reviewers
 *       can locate it without re-reading the diff.
 * --------------------------------------------------------------------------- */

static int
{target_fn}(/* TODO: function signature from source */)
{{
    /* TODO: paste body. {buf_decl_hint}
     *
     * Mark the suspect statement:
     *     {suspect_marker}
     */
    return -1;  /* placeholder */
}}

/* ---------------------------------------------------------------------------
 * libFuzzer / standalone entry point.
 * Walks `data` of length `size` into a single invocation of the target.
 * --------------------------------------------------------------------------- */

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{{
    /* TODO: shape `data`/`size` into the arguments {target_fn} expects.
     * Reject obviously-too-small inputs cheaply so the fuzzer doesn't
     * waste cycles on inputs the gate would reject anyway.
     */
    if (size < {min_input_size}) return 0;

    /* TODO: build the call. The buffer below is a sketch — adjust
     * to match the bug shape ({oob_hint}).
     */
    /*
    struct {daemon}_msg *msg = (struct {daemon}_msg *)data;
    {target_fn}(msg);
    */

    (void)data; (void)size;
    return 0;
}}

#ifdef STANDALONE
int
main(int argc, char **argv)
{{
    if (argc != 2) {{
        fprintf(stderr, "usage: %s <payload-file>\\n", argv[0]);
        return 2;
    }}
    FILE *f = fopen(argv[1], "rb");
    if (!f) {{ perror(argv[1]); return 1; }}
    uint8_t buf[65536];
    size_t n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    return LLVMFuzzerTestOneInput(buf, n);
}}
#endif

/* ---------------------------------------------------------------------------
 * NOTES — fill in as the harness gets tested:
 *
 *   ASAN output (first crash):
 *
 *
 *   Frame layout (from frame_check.py):
 *
 *
 *   Verdict (FINDING / CANDIDATE / DEMONSTRATED-UNEXPLOITABLE / DOWNGRADED):
 *
 *
 *   Live-test result (if applicable):
 *
 *
 * --------------------------------------------------------------------------- */
"""


def main():
    p = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--bug-id", required=True, help="e.g. EIGRPD-001 or LDPD-003")
    p.add_argument("--target-fn", required=True, help="Target function name (no parens)")
    p.add_argument("--daemon", required=True, help="Daemon name (eigrpd, ldpd, ospf6d, etc.)")
    p.add_argument("--source-file", default=None,
                   help="Optional: source path, e.g. usr.sbin/eigrpd/util.c")
    p.add_argument("--suspect-line", type=int, default=None,
                   help="Optional: line number of the suspect statement")
    p.add_argument("--buf-type", default=None,
                   help="Optional: destination buffer type (e.g. 'struct in6_addr')")
    p.add_argument("--buf-size", type=int, default=None,
                   help="Optional: destination buffer size in bytes")
    p.add_argument("--oob-size", type=int, default=None,
                   help="Optional: expected OOB write/read size in bytes")
    p.add_argument("--min-input-size", type=int, default=8,
                   help="Minimum input size the harness should accept (default 8)")
    p.add_argument("--notes", default=None, help="Free-text notes block")
    p.add_argument("--output", required=True, help="Output .c file path")
    p.add_argument("--force", action="store_true", help="Overwrite if exists")
    args = p.parse_args()

    if os.path.exists(args.output) and not args.force:
        sys.exit(f"ERROR: {args.output} exists; use --force to overwrite")

    source_info = ""
    source_path_hint = "the daemon's source"
    if args.source_file:
        source_info = f"\n * Source:  {args.source_file}"
        source_path_hint = args.source_file
        if args.suspect_line:
            source_info += f":{args.suspect_line}"

    suspect_marker = "/* SUSPECT — bug here */"
    if args.suspect_line:
        suspect_marker = f"/* SUSPECT — {args.source_file or 'source'}:{args.suspect_line} */"

    buf_decl_hint = "Set up local buffers verbatim from source."
    if args.buf_type and args.buf_size is not None:
        buf_decl_hint = (
            f"Local: `{args.buf_type}` of {args.buf_size} bytes — "
            f"the OOB target. Place near the start so ASAN catches the write."
        )

    oob_hint = "OOB size unknown — see bug dossier"
    if args.oob_size is not None:
        oob_hint = f"OOB ~{args.oob_size} bytes past buffer end"

    notes_block = ""
    if args.notes:
        wrapped = textwrap.fill(
            args.notes, width=70, initial_indent=" * Notes:   ",
            subsequent_indent=" *          ",
        )
        notes_block = "\n" + wrapped

    rendered = SKELETON.format(
        bug_id=args.bug_id,
        bug_id_lower=args.bug_id.lower().replace("-", "_"),
        target_fn=args.target_fn,
        daemon=args.daemon,
        source_info=source_info,
        source_path_hint=source_path_hint,
        suspect_marker=suspect_marker,
        buf_decl_hint=buf_decl_hint,
        min_input_size=args.min_input_size,
        oob_hint=oob_hint,
        date=datetime.date.today().isoformat(),
        notes_block=notes_block,
    )

    with open(args.output, "w") as fp:
        fp.write(rendered)

    line_count = len(rendered.splitlines())
    print(f"Wrote {args.output} ({line_count} lines).")
    print()
    print("Next steps:")
    print("  1. Paste the daemon's struct definitions into the first TODO block")
    print(f"  2. Paste {args.target_fn}'s body into the second TODO block")
    print("  3. Mark the suspect statement with /* SUSPECT */")
    print("  4. Shape the LLVMFuzzerTestOneInput call to drive your target")
    print("  5. Build:")
    print(f"       clang -O0 -g -fsanitize=address,undefined -DSTANDALONE \\")
    print(f"             -o /tmp/{args.bug_id.lower().replace('-', '_')}_verify {args.output}")
    print(f"  6. Run: /tmp/{args.bug_id.lower().replace('-', '_')}_verify <payload-file>")


if __name__ == "__main__":
    main()
