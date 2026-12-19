window.BENCHMARK_DATA = {
  "lastUpdate": 1797686158940,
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
          "id": "4553a597ca183c728297523026098c545837544f",
          "message": "Merge pull request #387 from hahwul/improve/payload-pattern-coverage\n\nExpand payload attack patterns and validate target routing across JWS, JWE, key resolution, and claims.",
          "timestamp": "2026-12-19T22:10:22+09:00",
          "tree_id": "d317a4565b5fe62aff48a1a31b178444061456b0",
          "url": "https://github.com/hahwul/jwt-hack/commit/4553a597ca183c728297523026098c545837544f"
        },
        "date": 1797686158457,
        "tool": "cargo",
        "benches": [
          {
            "name": "encode_hs256",
            "value": 802,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "encode_hs256_compressed",
            "value": 17435,
            "range": "± 165",
            "unit": "ns/iter"
          },
          {
            "name": "decode",
            "value": 973,
            "range": "± 30",
            "unit": "ns/iter"
          },
          {
            "name": "verify_hs256",
            "value": 1818,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "verify_hs256_fastpath",
            "value": 1300,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "crack_dict_8_words",
            "value": 10378,
            "range": "± 206",
            "unit": "ns/iter"
          },
          {
            "name": "crack_brute_len3_lower",
            "value": 23034736,
            "range": "± 174369",
            "unit": "ns/iter"
          }
        ]
      }
    ]
  }
}