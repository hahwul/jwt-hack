window.BENCHMARK_DATA = {
  "lastUpdate": 1796906270646,
  "repoUrl": "https://github.com/hahwul/jwt-hack",
  "entries": {
    "jwt-hack benchmarks": [
      {
        "commit": {
          "author": {
            "email": "hahwul@gmail.com",
            "name": "hahwul",
            "username": "hahwul"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "300e1eced50de450eaee7095a06d62df855b5bdf",
          "message": "fix(server): report JSON startup after binding (#359)",
          "timestamp": "2026-11-21T22:28:03+09:00",
          "tree_id": "630b05b2e2d5f594b8abda3b1cfaa16965015458",
          "url": "https://github.com/hahwul/jwt-hack/commit/300e1eced50de450eaee7095a06d62df855b5bdf"
        },
        "date": 1795268015632,
        "tool": "cargo",
        "benches": [
          {
            "name": "encode_hs256",
            "value": 604,
            "range": "± 16",
            "unit": "ns/iter"
          },
          {
            "name": "encode_hs256_compressed",
            "value": 5724,
            "range": "± 125",
            "unit": "ns/iter"
          },
          {
            "name": "decode",
            "value": 684,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "verify_hs256",
            "value": 1354,
            "range": "± 38",
            "unit": "ns/iter"
          },
          {
            "name": "verify_hs256_fastpath",
            "value": 969,
            "range": "± 24",
            "unit": "ns/iter"
          },
          {
            "name": "crack_dict_8_words",
            "value": 7538,
            "range": "± 127",
            "unit": "ns/iter"
          },
          {
            "name": "crack_brute_len3_lower",
            "value": 16423162,
            "range": "± 469020",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "hahwul@gmail.com",
            "name": "hahwul",
            "username": "hahwul"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "939cb6959fd714abd7c9e4fa05caf4f25fcc7951",
          "message": "fix(decode): preserve claims that overlap timestamp annotations (#360)",
          "timestamp": "2026-11-21T22:31:38+09:00",
          "tree_id": "da977ddfa7eff1347a820e6403542cb4381a1e1c",
          "url": "https://github.com/hahwul/jwt-hack/commit/939cb6959fd714abd7c9e4fa05caf4f25fcc7951"
        },
        "date": 1795268209158,
        "tool": "cargo",
        "benches": [
          {
            "name": "encode_hs256",
            "value": 808,
            "range": "± 13",
            "unit": "ns/iter"
          },
          {
            "name": "encode_hs256_compressed",
            "value": 17173,
            "range": "± 71",
            "unit": "ns/iter"
          },
          {
            "name": "decode",
            "value": 951,
            "range": "± 14",
            "unit": "ns/iter"
          },
          {
            "name": "verify_hs256",
            "value": 1775,
            "range": "± 34",
            "unit": "ns/iter"
          },
          {
            "name": "verify_hs256_fastpath",
            "value": 1285,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "crack_dict_8_words",
            "value": 10349,
            "range": "± 75",
            "unit": "ns/iter"
          },
          {
            "name": "crack_brute_len3_lower",
            "value": 22938010,
            "range": "± 93009",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "c5b6824b86d5ac5a18afdb62ca3dee567582c2d0",
          "message": "build(deps): bump jsonwebtoken from 11.1.0 to 12.0.0 (#363)\n\n* build(deps): bump jsonwebtoken from 11.1.0 to 12.0.0\n\nBumps [jsonwebtoken](https://github.com/Keats/jsonwebtoken) from 11.1.0 to 12.0.0.\n- [Changelog](https://github.com/Keats/jsonwebtoken/blob/master/CHANGELOG.md)\n- [Commits](https://github.com/Keats/jsonwebtoken/compare/v11.1.0...v12.0.0)\n\n---\nupdated-dependencies:\n- dependency-name: jsonwebtoken\n  dependency-version: 12.0.0\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\n\n* fix(jwt): adapt to jsonwebtoken 12.0 fallible HMAC key constructors\n\n---------\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>\nCo-authored-by: hahwul <hahwul@gmail.com>",
          "timestamp": "2026-11-22T11:19:56+09:00",
          "tree_id": "7edb3cb270a70e1dd7f437f630c91e50ef27a5f6",
          "url": "https://github.com/hahwul/jwt-hack/commit/c5b6824b86d5ac5a18afdb62ca3dee567582c2d0"
        },
        "date": 1795314391909,
        "tool": "cargo",
        "benches": [
          {
            "name": "encode_hs256",
            "value": 1033,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "encode_hs256_compressed",
            "value": 11944,
            "range": "± 83",
            "unit": "ns/iter"
          },
          {
            "name": "decode",
            "value": 1236,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "verify_hs256",
            "value": 2400,
            "range": "± 13",
            "unit": "ns/iter"
          },
          {
            "name": "verify_hs256_fastpath",
            "value": 1478,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "crack_dict_8_words",
            "value": 11890,
            "range": "± 25",
            "unit": "ns/iter"
          },
          {
            "name": "crack_brute_len3_lower",
            "value": 26232731,
            "range": "± 55533",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "dd7e8d2216d04f6f0e027c471e35c934a739ebbc",
          "message": "build(deps): bump josekit from 0.10.4 to 0.11.1 (#374)\n\nBumps [josekit](https://github.com/hidekatsu-izuno/josekit-rs) from 0.10.4 to 0.11.1.\n- [Commits](https://github.com/hidekatsu-izuno/josekit-rs/compare/v0.10.4...v0.11.1)\n\n---\nupdated-dependencies:\n- dependency-name: josekit\n  dependency-version: 0.11.1\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-12-08T12:16:37+09:00",
          "tree_id": "e02b28ed728b98b9c2ac338d7af801e21a6e1fa1",
          "url": "https://github.com/hahwul/jwt-hack/commit/dd7e8d2216d04f6f0e027c471e35c934a739ebbc"
        },
        "date": 1796700138296,
        "tool": "cargo",
        "benches": [
          {
            "name": "encode_hs256",
            "value": 842,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "encode_hs256_compressed",
            "value": 17483,
            "range": "± 46",
            "unit": "ns/iter"
          },
          {
            "name": "decode",
            "value": 937,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "verify_hs256",
            "value": 1812,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "verify_hs256_fastpath",
            "value": 1292,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "crack_dict_8_words",
            "value": 10311,
            "range": "± 62",
            "unit": "ns/iter"
          },
          {
            "name": "crack_brute_len3_lower",
            "value": 22846565,
            "range": "± 68091",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "249682f0808ba01cf1e8e7705b0d81112d5fbe25",
          "message": "build(deps): bump ansi-to-tui from 8.0.1 to 9.0.0 (#372)\n\nBumps [ansi-to-tui](https://github.com/ratatui/ansi-to-tui) from 8.0.1 to 9.0.0.\n- [Release notes](https://github.com/ratatui/ansi-to-tui/releases)\n- [Changelog](https://github.com/ratatui/ansi-to-tui/blob/main/CHANGELOG.md)\n- [Commits](https://github.com/ratatui/ansi-to-tui/compare/v8.0.1...v9.0.0)\n\n---\nupdated-dependencies:\n- dependency-name: ansi-to-tui\n  dependency-version: 9.0.0\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-12-08T12:16:25+09:00",
          "tree_id": "7425c6698795cd726c7965945cde9c70c890a410",
          "url": "https://github.com/hahwul/jwt-hack/commit/249682f0808ba01cf1e8e7705b0d81112d5fbe25"
        },
        "date": 1796700188551,
        "tool": "cargo",
        "benches": [
          {
            "name": "encode_hs256",
            "value": 1038,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "encode_hs256_compressed",
            "value": 21820,
            "range": "± 36",
            "unit": "ns/iter"
          },
          {
            "name": "decode",
            "value": 1252,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "verify_hs256",
            "value": 2445,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "verify_hs256_fastpath",
            "value": 1633,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "crack_dict_8_words",
            "value": 13390,
            "range": "± 138",
            "unit": "ns/iter"
          },
          {
            "name": "crack_brute_len3_lower",
            "value": 28947063,
            "range": "± 676534",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "hahwul@gmail.com",
            "name": "hahwul",
            "username": "hahwul"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "239ad5754f0e6c00c0c8df57f58555a3df8685d5",
          "message": "chore: clean up code comments (#377)\n\nRemove redundant comments, obsolete explanations, and prompt fragments. Keep the rationale for standards, compatibility, and implementation constraints.",
          "timestamp": "2026-12-09T13:38:57+09:00",
          "tree_id": "df0073472911a166cb4f28986b120c8b835b938a",
          "url": "https://github.com/hahwul/jwt-hack/commit/239ad5754f0e6c00c0c8df57f58555a3df8685d5"
        },
        "date": 1796791530393,
        "tool": "cargo",
        "benches": [
          {
            "name": "encode_hs256",
            "value": 1060,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "encode_hs256_compressed",
            "value": 11864,
            "range": "± 76",
            "unit": "ns/iter"
          },
          {
            "name": "decode",
            "value": 1223,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "verify_hs256",
            "value": 2300,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "verify_hs256_fastpath",
            "value": 1480,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "crack_dict_8_words",
            "value": 11779,
            "range": "± 108",
            "unit": "ns/iter"
          },
          {
            "name": "crack_brute_len3_lower",
            "value": 26214076,
            "range": "± 141260",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "hahwul@gmail.com",
            "name": "hahwul",
            "username": "hahwul"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "2d76c95c323967975af7e154f6cadd0637cef4ce",
          "message": "fix: accept hyphen-prefixed encode secrets (#378)\n\nAllow hyphen-prefixed values for encode --secret and show the help banner only when clap displays help. Add a CLI regression test that verifies signatures produced with hyphen-prefixed keys.\n\nRefs #371.",
          "timestamp": "2026-12-09T22:50:15+09:00",
          "tree_id": "7e3d556ce6a0a5d46fcab7654f23fcdb321c07e7",
          "url": "https://github.com/hahwul/jwt-hack/commit/2d76c95c323967975af7e154f6cadd0637cef4ce"
        },
        "date": 1796824611173,
        "tool": "cargo",
        "benches": [
          {
            "name": "encode_hs256",
            "value": 1073,
            "range": "± 13",
            "unit": "ns/iter"
          },
          {
            "name": "encode_hs256_compressed",
            "value": 11623,
            "range": "± 172",
            "unit": "ns/iter"
          },
          {
            "name": "decode",
            "value": 1252,
            "range": "± 27",
            "unit": "ns/iter"
          },
          {
            "name": "verify_hs256",
            "value": 2350,
            "range": "± 22",
            "unit": "ns/iter"
          },
          {
            "name": "verify_hs256_fastpath",
            "value": 1477,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "crack_dict_8_words",
            "value": 11885,
            "range": "± 82",
            "unit": "ns/iter"
          },
          {
            "name": "crack_brute_len3_lower",
            "value": 26299911,
            "range": "± 626495",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "hahwul@gmail.com",
            "name": "hahwul",
            "username": "hahwul"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "b7665e19a5d5c44103ae4d84b981161c205d3616",
          "message": "fix: handle JWT verification and shell input edge cases (#379)",
          "timestamp": "2026-12-10T20:41:16+09:00",
          "tree_id": "2f7fb52aeec90f322c3e890586c8abcd5101894a",
          "url": "https://github.com/hahwul/jwt-hack/commit/b7665e19a5d5c44103ae4d84b981161c205d3616"
        },
        "date": 1796903259750,
        "tool": "cargo",
        "benches": [
          {
            "name": "encode_hs256",
            "value": 1012,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "encode_hs256_compressed",
            "value": 12512,
            "range": "± 20",
            "unit": "ns/iter"
          },
          {
            "name": "decode",
            "value": 1151,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "verify_hs256",
            "value": 2210,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "verify_hs256_fastpath",
            "value": 1526,
            "range": "± 19",
            "unit": "ns/iter"
          },
          {
            "name": "crack_dict_8_words",
            "value": 12222,
            "range": "± 186",
            "unit": "ns/iter"
          },
          {
            "name": "crack_brute_len3_lower",
            "value": 27122285,
            "range": "± 178038",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "hahwul@gmail.com",
            "name": "hahwul",
            "username": "hahwul"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "4f34f9ff4727e30fbf1adef7f0e95fac2839c126",
          "message": "fix: handle CLI help and shell viewport edge cases (#380)",
          "timestamp": "2026-12-10T21:32:16+09:00",
          "tree_id": "148ad28978558f25068d2994182932ea3104818b",
          "url": "https://github.com/hahwul/jwt-hack/commit/4f34f9ff4727e30fbf1adef7f0e95fac2839c126"
        },
        "date": 1796906269742,
        "tool": "cargo",
        "benches": [
          {
            "name": "encode_hs256",
            "value": 590,
            "range": "± 22",
            "unit": "ns/iter"
          },
          {
            "name": "encode_hs256_compressed",
            "value": 5756,
            "range": "± 142",
            "unit": "ns/iter"
          },
          {
            "name": "decode",
            "value": 730,
            "range": "± 29",
            "unit": "ns/iter"
          },
          {
            "name": "verify_hs256",
            "value": 1378,
            "range": "± 103",
            "unit": "ns/iter"
          },
          {
            "name": "verify_hs256_fastpath",
            "value": 966,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "crack_dict_8_words",
            "value": 7600,
            "range": "± 189",
            "unit": "ns/iter"
          },
          {
            "name": "crack_brute_len3_lower",
            "value": 16994899,
            "range": "± 475095",
            "unit": "ns/iter"
          }
        ]
      }
    ]
  }
}