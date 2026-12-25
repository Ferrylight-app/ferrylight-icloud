"""Compare selected IDs to the real 1.36.2 predicate, independently of parser status."""
import datetime
import logging
from icloudpd.base import where_builder
from pyicloud_ipd.services.photos import PhotoAsset


def compare(run, asset, master):
    cases = [
        ["--skip-created-after", "1970-01-02T00:00:00+01:00"],
        ["--skip-created-before", "1970-01-01T00:00:00.001Z"],
        ["--skip-created-before", "1969-12-31T23:59:59-01:00"],
        ["--skip-created-after", "1970-01-01T23:59:59-00:01"],
        ["--skip-created-before", "1970-01-01T00:00:00Z", "--skip-created-after", "1970-01-01T00:00:00Z"],
        [], ["--skip-screenshots"], ["--skip-videos"], ["--skip-photos"],
        ["--skip-created-before", "1970-01-02"], ["--skip-created-after", "1970-01-01"],
        ["--skip-created-before", "1970-01-01", "--skip-created-after", "1970-01-02"],
        ["--exclude-filename", "img_*.jpg"], ["--exclude-filename", "file?.jpg", "--exclude-filename", "*.MOV"],
        ["--exclude-filename", "img_??.jpg"], ["--skip-screenshots", "--exclude-filename", "*.JpG"],
    ]
    import itertools
    matrix = []
    for media,screen,pattern,dates in itertools.product(
            [[], ["--skip-photos"], ["--skip-videos"]],
            [[], ["--skip-screenshots"]],
            [[], ["--exclude-filename","IMG_42.jpg"], ["--exclude-filename","*.txt","--exclude-filename","photo??.jpg"]],
            [[], ["--skip-created-after","1970-01-02T00:00:00+01:00"],
             ["--skip-created-before","1970-01-01T00:00:00Z"],["--skip-created-before","1970-01-01","--skip-created-after","1970-01-02"],
             ["--skip-created-after","1970-01-01T23:59:59-00:01"],
             ["--skip-created-before","1969-12-31T23:59:59-01:00"]]):
        matrix.append(media+screen+pattern+dates)
    import json
    for flags in cases+matrix:
        def cutoff(key):
            if key not in flags:
                return None
            value = datetime.datetime.fromisoformat(flags[flags.index(key) + 1])
            return value if value.tzinfo else value.replace(tzinfo=datetime.timezone.utc)
        patterns = [flags[i + 1] for i, key in enumerate(flags) if key == "--exclude-filename"]
        expected = []
        for key in ("a", "b"):
            photo = PhotoAsset(master(), asset(key))
            if where_builder(logging.getLogger("test"), "--skip-videos" in flags,
                             cutoff("--skip-created-before"), cutoff("--skip-created-after"), "--skip-photos" in flags,
                             lambda p: "IMG_42.JPG", photo, skip_screenshots="--skip-screenshots" in flags,
                             exclude_filenames=patterns):
                expected.append(key)
        actual = [v["id"] for v in json.loads(run(*flags))]
        assert actual == expected, (flags, actual, expected)
    print(f"PASS {len(matrix)} filter combinations against where_builder")
    print(f"PASS {len(cases)} selected ID comparisons against where_builder")
