# SPDX-License-Identifier: MPL-2.0
"""Deterministic, metadata-only Git path checks.

A name match is an indication to review, not proof of exposed credentials.
No file content, path or credential is included in any finding.
"""
from __future__ import annotations

import hashlib
import re
import subprocess
import threading
from codeguard.core import (
    CodeGuardError, GIT_TIMEOUT_SECONDS, SCHEMA_VERSION, ScanContext, Scanner,
)

_SAMPLE_SUFFIXES = (".example", ".sample", ".template", ".dist")
# OpenSSH security-key-backed *_sk identity files contain sensitive private-key
# handles, not necessarily exportable private-key bytes. Treat exact conventional
# names as review cues; never imply the hardware token itself is compromised.
_PRIVATE_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
                  "id_ecdsa_sk", "id_ed25519_sk"}
# Exact credential-capable dotfiles only; a match is a review cue, not proof
# of an embedded token. Avoid generic .rc/.cnf and sample/template names.
# .npmrc can hold npm registry auth tokens; .pypirc can hold upload credentials.
_CREDENTIAL_DOTFILES = {".netrc", "_netrc", ".pgpass", ".npmrc", ".pypirc"}
# Redis 7 multipart AOF uses a manifest and numbered base/incremental segments.
# Only the conventional appendonly.aof prefix and bounded, non-zero sequence
# numbers are considered; arbitrary *.aof / *.rdb names remain out of scope.
_REDIS_MULTIPART_AOF_RE = re.compile(
    r"appendonly\.aof\.[1-9][0-9]{0,5}\.(?:base\.(?:rdb|aof)|incr\.aof)"
)
_COMPRESSED_DB_SUFFIXES = (
    ".sql.gz", ".sql.xz", ".sql.bz2", ".sql.zst", ".sql.zstd",
    ".dump.gz", ".dump.xz", ".dump.bz2", ".dump.zst", ".dump.zstd",
    # Zip-packaged database exports are possible artifacts, not proof of contents.
    # Only explicit database extensions directly before .zip qualify.
    ".sql.zip", ".dump.zip", ".db.zip", ".sqlite.zip", ".sqlite3.zip",
    # Compressed SQLite databases are possible tracked data exports.
    # Both .zst and .zstd are conventional Zstandard filename suffixes.
    # Metadata-only: never decompress/parse or infer confirmed exposure.
    ".sqlite.gz", ".sqlite3.gz", ".db.gz",
    ".sqlite.xz", ".sqlite3.xz", ".db.xz",
    ".sqlite.bz2", ".sqlite3.bz2", ".db.bz2",
    ".sqlite.zst", ".sqlite3.zst", ".db.zst",
    ".sqlite.zstd", ".sqlite3.zstd", ".db.zstd",
)
# ZIP-packaged backups are filename-only review cues; they may be benign.
# Keep them separate from database-specific formats for precise documentation.
_ZIP_BACKUP_SUFFIXES = (".bak.zip", ".backup.zip")
# Conventional compressed backup suffixes are possible artifacts, not proof of
# contents. Require a basename stem and retain explicit fixture exclusions.
_COMPRESSED_BACKUP_SUFFIXES = tuple(
    f".{kind}.{compression}"
    for kind in ("bak", "backup")
    for compression in ("gz", "xz", "bz2", "zst", "zstd")
)
# "test" is deliberately not a fixture cue: test databases can contain real data.
_COMPRESSED_DB_FIXTURE_CUES = {
    "example", "examples", "sample", "samples", "template", "templates",
    "fixture", "fixtures", "mock", "dummy", "synthetic", "fake",
}
_EXPORT_SUFFIXES = (
    ".sql", *_COMPRESSED_DB_SUFFIXES, *_COMPRESSED_BACKUP_SUFFIXES,
    *_ZIP_BACKUP_SUFFIXES, ".dump", ".bak", ".backup",
)
# Common compressed log exports are filename-only, low-severity review cues.
# No archive decompression or log-content inspection is performed.
_COMPRESSED_LOG_SUFFIXES = (
    ".log.gz", ".log.xz", ".log.bz2", ".log.zst", ".log.zstd", ".log.zip",
)
# Numeric logrotate suffixes are common, but only 0-999 without zero padding
# are recognized to avoid matching arbitrary dotted data/archive names.
_ROTATED_COMPRESSED_LOG_RE = re.compile(
    r"(?P<stem>.+)\.log\.(?:0|[1-9][0-9]{0,2})\.(?:gz|xz|bz2|zst|zstd|zip)"
)
# Uncompressed logrotate names are also common Git-tracked artifacts.
# Only bounded decimal indices 0-999 without leading zeros are recognized.
_ROTATED_PLAIN_LOG_RE = re.compile(
    r"(?P<stem>.+)\.log\.(?:0|[1-9][0-9]{0,2})"
)
_LOG_SUFFIXES = (".log",)
_DATA_SUFFIXES = (".sqlite", ".sqlite3", ".db")
# SQLite sidecars may retain database pages, transactions or recovery state.
# Match the complete database suffix plus the sidecar suffix, not a bare -wal.
_SQLITE_SIDECAR_SUFFIXES = tuple(
    db_suffix + sidecar
    for db_suffix in _DATA_SUFFIXES
    for sidecar in ("-wal", "-shm", "-journal")
)
_KEY_SUFFIXES = (".p12", ".pfx", ".key")
# Zstandard tarballs commonly use .tar.zst, .tar.zstd, or .tzst.
# This is a whole-token archive filename cue, never evidence of contents.
_ARCHIVE_SUFFIXES = (
    ".zip", ".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst",
    ".tar.zstd", ".tzst", ".tar", ".tgz", ".7z",
)
_ARCHIVE_CUES = {"backup", "backups", "dump", "dumps", "export", "exports"}
_STRUCTURED_SUFFIXES = (".csv", ".tsv", ".json", ".jsonl", ".ndjson")
_STRUCTURED_SUBJECTS = {"customer", "customers", "client", "clients", "employee", "employees", "payroll", "user", "users"}
_STRUCTURED_EXPORT_CUES = {"export", "exports", "dump", "backup", "records", "roster", "production", "prod", "live"}
_STRUCTURED_SAMPLE_CUES = {"example", "sample", "template", "fixture", "mock", "dummy", "test", "tests"}
# Test-labelled exports can still be live/production data. Retain strong fixture
# exclusions, but let explicit production markers override only test/tests.
_STRUCTURED_PRODUCTION_CUES = {"production", "prod", "live"}
_ARCHIVE_SAMPLE_CUES = _STRUCTURED_SAMPLE_CUES | {"examples", "samples", "fixtures", "fake", "synthetic", "testing"}


def _structured_data_export(name: str) -> bool:
    """Flag structured personal-data exports conservatively using filenames only."""
    suffix = next((part for part in _STRUCTURED_SUFFIXES if name.endswith(part)), None)
    if suffix is None:
        return False
    tokens = set(re.split(r"[._-]+", name[:-len(suffix)]))
    # A "test" token alone is ambiguous; a separate explicit production cue
    # is stronger evidence than a test label. Genuine sample/fixture markers
    # continue to suppress this filename-only, possible-confidence heuristic.
    exclusions = (_STRUCTURED_SAMPLE_CUES - {"test", "tests"}
                  if tokens.intersection(_STRUCTURED_PRODUCTION_CUES)
                  else _STRUCTURED_SAMPLE_CUES)
    return (not tokens.intersection(exclusions)
            and bool(tokens.intersection(_STRUCTURED_SUBJECTS))
            and bool(tokens.intersection(_STRUCTURED_EXPORT_CUES)))



def _archive_backup_candidate(name: str) -> bool:
    """Require whole-token backup/export cues, not substrings of tool names."""
    suffix = next((part for part in _ARCHIVE_SUFFIXES if name.endswith(part)), None)
    if suffix is None:
        return False
    tokens = set(re.split(r"[\W_]+", name[:-len(suffix)]))
    # A test label alone does not establish that an explicitly production/live
    # backup is synthetic. Strong fixture markers still suppress the heuristic.
    exclusions = (_ARCHIVE_SAMPLE_CUES - {"test", "tests"}
                  if tokens.intersection(_STRUCTURED_PRODUCTION_CUES)
                  else _ARCHIVE_SAMPLE_CUES)
    return (bool(tokens.intersection(_ARCHIVE_CUES))
            and not bool(tokens.intersection(exclusions)))


def _private_key_pem_name(name: str) -> bool:
    """Conservative PEM filename hint; never infer contents from extension alone."""
    if not name.endswith(".pem"):
        return False
    stem = name[:-4]
    tokens = set(re.split(r"[._-]+", stem))
    return stem in _PRIVATE_NAMES or {"private", "key"}.issubset(tokens)


def _firebase_adminsdk_key_name(name: str) -> bool:
    """Recognize conventional downloaded Firebase Admin SDK key JSON names.

    Filename metadata is only a possible-exposure cue; no JSON is read.
    """
    match = re.fullmatch(
        r"([a-z0-9][a-z0-9._-]*)-firebase-adminsdk-[a-z0-9]{5}-[a-f0-9]{10,}\.json",
        name,
    )
    if match is None:
        return False
    # Explicit fixture names should not create noisy key-exposure findings.
    # Do not suppress a generic "test" project: that may be a real project.
    sample_cues = {
        "example", "examples", "sample", "samples", "fixture", "fixtures",
        "template", "templates", "mock", "dummy", "synthetic",
    }
    project_tokens = set(re.split(r"[._-]+", match.group(1)))
    return not bool(project_tokens.intersection(sample_cues))


def _service_account_json_name(name: str) -> bool:
    """Conservative filename-only hint for possible cloud service-account keys."""
    if not name.endswith(".json"):
        return False
    tokens = re.split(r"[._-]+", name[:-5])
    # Exclude example/schema/config files rather than treating all service-account
    # JSON documents as credentials. Never infer contents from a filename.
    if set(tokens).intersection(_STRUCTURED_SAMPLE_CUES):
        return False
    if not any(left == "service" and right == "account"
               for left, right in zip(tokens, tokens[1:])):
        return False
    allowed = {
        "service", "account", "key", "credentials", "credential",
        "gcp", "google", "firebase", "prod", "production", "live",
    }
    return all(token in allowed for token in tokens)


def _compressed_db_fixture_name(name: str) -> bool:
    """Suppress explicit compressed export/backup fixtures, never infer safe contents."""
    suffix = next(
        (part for part in (
            *_COMPRESSED_DB_SUFFIXES, *_COMPRESSED_BACKUP_SUFFIXES,
            *_ZIP_BACKUP_SUFFIXES,
        ) if name.endswith(part)),
        None,
    )
    if suffix is None:
        return False
    stem = name[:-len(suffix)]
    return not stem or bool(
        set(re.split(r"[._-]+", stem)).intersection(_COMPRESSED_DB_FIXTURE_CUES)
    )


def _compressed_log_stem(name: str) -> str | None:
    """Return basename stem for direct or conservatively numbered compressed logs."""
    suffix = next((part for part in _COMPRESSED_LOG_SUFFIXES if name.endswith(part)), None)
    if suffix is not None:
        return name[:-len(suffix)]
    match = _ROTATED_COMPRESSED_LOG_RE.fullmatch(name)
    return match.group("stem") if match else None


def _plain_rotated_log_stem(name: str) -> str | None:
    """Return a non-fixture stem for a bounded uncompressed log rotation."""
    match = _ROTATED_PLAIN_LOG_RE.fullmatch(name)
    if match is None:
        return None
    stem = match.group("stem")
    if set(re.split(r"[._-]+", stem)).intersection(_COMPRESSED_DB_FIXTURE_CUES):
        return None
    return stem


def _compressed_log_fixture_name(name: str) -> bool:
    """Exclude explicit compressed-log fixtures and extension-only filenames."""
    stem = _compressed_log_stem(name)
    if stem is None:
        return False
    return not stem or bool(
        set(re.split(r"[._-]+", stem)).intersection(_COMPRESSED_DB_FIXTURE_CUES)
    )


def _classify(path: bytes) -> tuple[str, str] | None:
    components = path.decode("utf-8", "surrogateescape").lower().split("/")
    name = components[-1]
    # Sample suffixes are component boundaries, not arbitrary prefixes.
    # Thus .env.sample.local is safe, but .env.examplex is not silently exempt.
    if name.endswith(_SAMPLE_SUFFIXES) or (
        name.startswith(".env.")
        and any(
            component in ("example", "sample", "template", "dist")
            for component in name[5:].split(".")
        )
    ):
        return None
    if _compressed_db_fixture_name(name) or _compressed_log_fixture_name(name):
        return None
    if name in _CREDENTIAL_DOTFILES:
        return ("high", "possible-credential-dotfile filename")
    # Git credential-store may persist URL-embedded credentials in plaintext.
    # An exact basename is a review cue, never proof that secrets are present.
    if name == ".git-credentials":
        return ("high", "possible-git-credential-store filename")
    # Vault CLI token helper may persist a login token in ~/.vault-token.
    # Match the exact basename only; filename metadata cannot prove a token
    # is present, and neither the path nor any content enters the finding.
    if name == ".vault-token":
        return ("high", "possible-vault-cli-token filename")
    # MySQL clients may store plaintext passwords in ~/.my.cnf or encrypted
    # login credentials in ~/.mylogin.cnf. A matching basename is only a
    # review cue, not evidence that credentials or usable secrets are present.
    # Avoid generic my.cnf server configurations and sample/template suffixes.
    if name == ".my.cnf":
        return ("high", "possible-mysql-client-config filename")
    if name == ".mylogin.cnf":
        return ("medium", "possible-mysql-login-store filename")
    # PostgreSQL service definitions can contain passwords or connection
    # settings, but the conventional ~/.pg_service.conf filename alone is
    # only a possible-exposure cue. Do not inspect service file contents or
    # flag generic pg_service.conf configurations and templates.
    if name == ".pg_service.conf":
        return ("medium", "possible-postgresql-service-config filename")
    # s3cmd commonly persists S3-compatible access credentials in .s3cfg.
    # Exact filename metadata is only a possible-exposure review cue; do not
    # read config contents, infer usable keys, or flag arbitrary *.s3cfg files.
    if name == ".s3cfg":
        return ("medium", "possible-s3cmd-config filename")
    # pip's conventional user-level pip.conf/pip.ini configuration can hold
    # index-url / extra-index-url values with embedded package-registry tokens.
    # Require the immediate pip or .pip directory plus an exact config basename:
    # generic pip.conf files elsewhere are not assumed to be auth material.
    # Filename metadata only: no config content or credential is inspected.
    if (len(components) >= 2 and components[-2] in {"pip", ".pip"}
            and name in {"pip.conf", "pip.ini"}):
        return ("medium", "possible-pip-package-index-config filename")
    # Poetry can store package-index HTTP basic credentials and tokens in
    # auth.toml under its conventional pypoetry configuration directory.
    # Only the exact immediate parent/basename is a possible-exposure cue;
    # do not read TOML, assume secrets exist, or flag unrelated auth.toml files.
    if len(components) >= 2 and components[-2:] == ["pypoetry", "auth.toml"]:
        return ("medium", "possible-poetry-auth-config filename")
    # Cargo's conventional .cargo/credentials and credentials.toml files can
    # store registry login tokens. Require the exact immediate .cargo parent
    # and known basenames; arbitrary credentials.toml is not enough.
    # Metadata is only a possible-exposure cue, not evidence of a valid token.
    # Never read file contents or contact a registry.
    if (len(components) >= 2 and components[-2] == ".cargo"
            and name in {"credentials", "credentials.toml"}):
        return ("high", "possible-cargo-registry-credentials filename")
    # RubyGems may persist API credentials in ~/.gem/credentials. Require the
    # exact .gem parent and basename; generic credentials files are not enough.
    # A tracked/staged filename is a possible-exposure review cue only: do not
    # inspect YAML, infer token validity, or expose the original Git path.
    if len(components) >= 2 and components[-2:] == [".gem", "credentials"]:
        return ("high", "possible-rubygems-credentials filename")
    # Maven user-level settings may include server credentials or encrypted
    # master-password material. Require the exact immediate .m2 directory
    # and conventional filenames; arbitrary settings.xml is not evidence.
    # Metadata-only: do not read XML or imply a usable credential exists.
    if (len(components) >= 2 and components[-2] == ".m2"
            and name in {"settings.xml", "settings-security.xml"}):
        return ("medium", "possible-maven-user-settings filename")
    # Gradle's user-home .gradle/gradle.properties can contain repository
    # credentials and signing properties. The project-root gradle.properties
    # is often intentionally versioned; do not treat that generic basename
    # as equivalent to user-home configuration. Require the exact immediate
    # .gradle parent. This is only a filename review cue, not proof of secrets.
    # No properties content or Git-index blob is read or exposed.
    if len(components) >= 2 and components[-2:] == [".gradle", "gradle.properties"]:
        return ("medium", "possible-gradle-user-properties filename")
    # Composer may store HTTP basic and registry OAuth credentials in auth.json
    # under COMPOSER_HOME (commonly .composer or composer). Require an exact
    # immediate parent and basename; generic auth.json is not enough. A Git
    # filename match is only a possible-exposure review cue, never proof of
    # valid credentials. Do not parse JSON or read Git-index/worktree content.
    if (len(components) >= 2 and components[-2] in {".composer", "composer"}
            and name == "auth.json"):
        return ("medium", "possible-composer-auth-config filename")
    # Ruby Bundler may persist private gem-server authentication in its
    # conventional .bundle/config file. The filename is only a possible
    # exposure review cue; do not read YAML, infer tokens, or flag generic
    # bundle/config or unrelated config files.
    if len(components) >= 2 and components[-2:] == [".bundle", "config"]:
        return ("medium", "possible-bundler-config filename")
    # rclone stores remote settings and sometimes OAuth tokens or access keys
    # in the conventional rclone/rclone.conf path. Require the immediate parent
    # to avoid treating arbitrary rclone.conf files as credential evidence.
    # This is a filename-only, possible-confidence review cue: do not read it.
    if len(components) >= 2 and components[-2:] == ["rclone", "rclone.conf"]:
        return ("medium", "possible-rclone-config filename")
    # Interactive shell/database REPL history files can persist commands that
    # include credentials or sensitive queries. An exact basename is only a
    # possible-exposure review cue: never inspect history or infer contents.
    # Many such files are harmless, empty, or deliberately synthetic.
    # redis-cli can persist interactive commands, including AUTH invocations,
    # in the conventional .rediscli_history file. This is only a filename cue.
    # The SQLite shell can persist interactive SQL in ~/.sqlite_history;
    # its basename alone does not establish that sensitive queries are present.
    if name in {".bash_history", ".zsh_history", ".python_history",
                ".mysql_history", ".psql_history", ".rediscli_history",
                ".sqlite_history"}:
        return ("medium", "possible-cli-history filename")
    # fish stores interactive commands in fish/fish_history under its data
    # directory. Require the immediate fish parent to avoid matching generic
    # files with this basename. Filename metadata is only a review cue; no
    # shell history is read and no credential exposure is inferred.
    if len(components) >= 2 and components[-2:] == ["fish", "fish_history"]:
        return ("medium", "possible-fish-shell-history filename")
    # Node.js REPL may persist interactive JavaScript commands in the exact
    # .node_repl_history file. A filename is only a possible review cue;
    # do not read commands, infer credentials, or inspect the worktree.
    if name == ".node_repl_history":
        return ("medium", "possible-node-repl-history filename")
    # Ruby's interactive IRB can persist entered commands in .irb_history.
    # The exact basename is only a possible exposure cue; never read history
    # contents or imply that a matching file contains credentials.
    if name == ".irb_history":
        return ("medium", "possible-ruby-irb-history filename")
    # IPython persists interactive input in the conventional SQLite history
    # database under .ipython/profile_<name>/history.sqlite. Require the
    # exact .ipython parent and a bounded profile name; arbitrary history.sqlite
    # files still follow the generic database-artifact path below.
    # Filename metadata is only a possible-exposure cue, never proof of
    # sensitive commands. Do not open or parse the SQLite file.
    if (len(components) >= 3 and components[-3] == ".ipython"
            and name == "history.sqlite"
            and re.fullmatch(r"profile_[a-z0-9][a-z0-9_-]{0,63}", components[-2])):
        return ("medium", "possible-ipython-history filename")
    # PowerShell PSReadLine persists interactive command history in the
    # conventional ConsoleHost_history.txt file under its PSReadLine folder.
    # Require the immediate parent and exact basename: a generic text file
    # with this name is not enough. Metadata only; contents are never read.
    if len(components) >= 2 and components[-2:] == [
        "psreadline", "consolehost_history.txt"
    ]:
        return ("medium", "possible-powershell-history filename")
    # Redis RDB snapshots and append-only files can contain application data.
    # Exact conventional basenames are metadata-only review cues, not evidence
    # that the file is a real Redis database or contains sensitive values.
    # Custom Redis filenames and multipart AOF segments are intentionally not
    # inferred from broad .rdb/.aof extensions to avoid unrelated matches.
    if name in {"dump.rdb", "appendonly.aof"}:
        return ("medium", "possible-redis-persistence filename")
    # Redis 7 multipart AOF manifests and conventional numbered segments may
    # contain or reference application data. Metadata alone is not evidence of
    # real Redis contents, and no manifest or segment bytes are opened.
    if name == "appendonly.aof.manifest" or _REDIS_MULTIPART_AOF_RE.fullmatch(name):
        return ("medium", "possible-redis-multipart-aof filename")
    # direnv loads .envrc as shell configuration after explicit user approval.
    # A tracked .envrc may contain local environment values or commands, but
    # its filename alone cannot establish a secret leak or unsafe execution.
    # Treat only the exact conventional basename as a medium/possible cue.
    if name == ".envrc":
        return ("medium", "possible-direnv-config filename")
    # Terraform state and its native backup can contain provider-managed
    # credentials or other sensitive resource attributes. Filenames are only
    # review cues; never inspect state contents or infer confirmed exposure.
    if ((name.endswith(".tfstate") and len(name) > len(".tfstate")) or
            (name.endswith(".tfstate.backup") and len(name) > len(".tfstate.backup"))):
        return ("high", "possible-terraform-state filename")
    # Terraform variable files may contain sensitive input values, but many
    # legitimate repositories intentionally track non-secret .tfvars files.
    # Keep this a medium-severity / possible-confidence filename review cue.
    # Match standard .tfvars and .tfvars.json suffixes with a nonempty stem;
    # the earlier sample/template guard excludes known fixture suffixes.
    tfvars_suffix = next(
        (suffix for suffix in (".tfvars.json", ".tfvars") if name.endswith(suffix)),
        None,
    )
    if tfvars_suffix is not None and len(name) > len(tfvars_suffix):
        stem = name[:-len(tfvars_suffix)]
        # Conventional sample variable files often use a *prefix* or a stem
        # token rather than a .example suffix. Suppress only explicit whole
        # sample tokens, not e.g. test.tfvars or prod_sampled.tfvars.
        # This is a filename-only heuristic, not proof of safe contents.
        sample_tokens = {
            "example", "examples", "sample", "samples", "template",
            "templates", "fixture", "fixtures", "mock", "dummy", "synthetic",
        }
        if set(re.split(r"[._-]+", stem)).intersection(sample_tokens):
            return None
        return ("medium", "possible-terraform-variable-values filename")
    # Saved Terraform plan artifacts can serialize sensitive resource values.
    # Filename metadata cannot prove the contents are sensitive, so this is
    # a medium-severity, possible-confidence review cue only. The conventional
    # extensionless "tfplan" and nonempty *.tfplan names are recognized.
    if name == "tfplan" or (name.endswith(".tfplan") and len(name) > len(".tfplan")):
        stem = name if name == "tfplan" else name[:-len(".tfplan")]
        # Explicit whole-token sample markers are not treated as live plans.
        # This trades off coverage for less noise; it does not certify safety.
        sample_tokens = {
            "example", "examples", "sample", "samples", "template",
            "templates", "fixture", "fixtures", "mock", "dummy", "synthetic",
        }
        if set(re.split(r"[._-]+", stem)).intersection(sample_tokens):
            return None
        return ("medium", "possible-terraform-plan filename")
    # Terraform CLI configuration can store registry/service credentials,
    # but it can also contain entirely non-sensitive settings. Match only
    # the documented Unix/macOS and Windows default config basenames; this
    # metadata-only medium-severity cue never claims an exposed token.
    if name in {".terraformrc", "terraform.rc"}:
        return ("medium", "possible-terraform-cli-config filename")
    # AWS shared-credentials files are identifiable only by their immediate
    # .aws parent directory; a generic credentials basename is not enough.
    if len(components) >= 2 and components[-2:] == [".aws", "credentials"]:
        return ("high", "possible-aws-credentials filename")
    # A conventional kubeconfig can contain credentials or authentication
    # references. Match only the exact .kube/config path, not generic config.
    if len(components) >= 2 and components[-2:] == [".kube", "config"]:
        return ("high", "possible-kubeconfig filename")
    # Docker CLI config.json may embed registry auth material. Require the
    # immediate .docker parent to avoid flagging generic JSON config files.
    if len(components) >= 2 and components[-2:] == [".docker", "config.json"]:
        return ("high", "possible-docker-registry-config filename")
    # Podman/Buildah/Skopeo may store registry login material in the
    # containers-image auth.json under a containers directory (including
    # XDG_RUNTIME_DIR or XDG_CONFIG_HOME). Require the immediate parent and
    # exact basename; generic auth.json is not sufficient. This is only a
    # medium/possible filename review cue: never read or infer credentials.
    if len(components) >= 2 and components[-2:] == ["containers", "auth.json"]:
        return ("medium", "possible-containers-registry-auth filename")
    # Helm OCI registry login data is conventionally stored at
    # $XDG_CONFIG_HOME/helm/registry/config.json. Require all three trailing
    # components to avoid flagging generic registry/config.json or unrelated
    # Helm configuration files. This is a possible filename cue only; do not
    # read JSON, infer usable tokens, or emit raw paths or file contents.
    if len(components) >= 3 and components[-3:] == ["helm", "registry", "config.json"]:
        return ("medium", "possible-helm-registry-auth filename")
    # Dart pub stores publishing credentials in dart/pub-credentials.json on
    # modern installations, and used .pub-cache/credentials.json through Dart
    # 2.14. Require the exact parent and basename to avoid treating unrelated
    # credentials.json or ordinary pub cache files as authentication evidence.
    # This is filename-only, possible-confidence evidence; never read tokens.
    if ((len(components) >= 2 and components[-2:] == ["dart", "pub-credentials.json"])
            or (len(components) >= 2 and components[-2:] == [".pub-cache", "credentials.json"])):
        return ("high", "possible-dart-pub-credentials filename")
    # Google Cloud SDK application-default credentials may include OAuth refresh
    # material. Require the exact gcloud parent and basename (including the
    # conventional .config/gcloud location); never inspect credential contents.
    if len(components) >= 2 and components[-2:] == ["gcloud", "application_default_credentials.json"]:
        return ("high", "possible-gcloud-adc filename")
    # Cloud SDK credential and access-token SQLite stores may persist auth
    # material. Require the immediate gcloud parent and exact known names;
    # unrelated SQLite databases remain on the ordinary artifact path.
    # This is a filename-only review cue, not proof of exposed credentials.
    if (len(components) >= 2 and components[-2] == "gcloud"
            and name in {"credentials.db", "access_tokens.db"}):
        return ("high", "possible-gcloud-sdk-credential-db filename")
    # GitHub CLI hosts.yml can hold an OAuth token. Require the exact
    # immediate gh parent and basename; generic hosts.yml is not a cue.
    # Metadata alone cannot establish whether credentials are present.
    if len(components) >= 2 and components[-2:] == ["gh", "hosts.yml"]:
        return ("high", "possible-gh-cli-hosts filename")
    # GitLab glab CLI can persist access tokens in its conventional global
    # glab-cli/config.yml when keyring storage is unavailable or disabled.
    # Require the exact immediate parent and basename; a generic config.yml
    # does not establish credential exposure. Never read YAML or emit paths.
    if len(components) >= 2 and components[-2:] == ["glab-cli", "config.yml"]:
        return ("medium", "possible-glab-cli-auth-config filename")
    # NuGet's documented user-wide config can contain package-source auth.
    # Require exact user-home location suffixes: .NET/Mono on Unix or the
    # Windows roaming AppData location. Ordinary solution-level NuGet.Config
    # is intentionally excluded because it is commonly committed on purpose.
    # This is filename-only possible exposure, not proof of any credentials.
    # Never read XML, Git blobs, worktree contents or emit original paths.
    if ((len(components) >= 3 and components[-3:] in (
            [".nuget", "nuget", "nuget.config"],
            [".config", "nuget", "nuget.config"]))
            or (len(components) >= 4 and components[-4:] ==
                ["appdata", "roaming", "nuget", "nuget.config"])):
        return ("medium", "possible-nuget-user-config filename")
    # Azure CLI token-cache files may contain locally cached authentication
    # material. Require the immediate .azure directory and exact known names;
    # generic Azure profiles, logs and JSON files are not credential cues.
    # A filename match is only a possible-exposure review cue.
    if (len(components) >= 2 and components[-2] == ".azure"
            and name in {"msal_token_cache.json", "accesstokens.json"}):
        return ("high", "possible-azure-cli-token-cache filename")
    if name == ".env" or name.startswith(".env.") or name in _PRIVATE_NAMES:
        return ("high", "configuration-or-key filename")
    # PuTTY's .ppk format stores private-key material. A filename alone
    # cannot establish key validity, passphrase protection or exposure.
    # Require a nonempty stem to avoid classifying a bare extension name.
    if name.endswith(".ppk") and len(name) > len(".ppk"):
        return ("high", "possible-putty-private-key filename")
    # KeePass .kdbx files are encrypted credential vaults. Their presence in
    # Git deserves review but does not establish plaintext exposure, weak
    # protection or a compromised password. Use medium/possible to avoid
    # treating filename metadata as a confirmed high-severity secret leak.
    if name.endswith(".kdbx") and len(name) > len(".kdbx"):
        return ("medium", "possible-keepass-vault filename")
    # Java/Android keystore files may hold private or secret keys, but may
    # instead contain only public certificates or a conventional debug key.
    # Metadata alone cannot prove exposure; report a medium/possible review cue.
    # Require a nonempty stem and preserve the global sample-suffix guard.
    java_suffix = next(
        (suffix for suffix in (".keystore", ".jceks", ".jks")
         if name.endswith(suffix) and len(name) > len(suffix)),
        None,
    )
    if java_suffix is not None:
        return ("medium", "possible-java-keystore filename")
    # PKCS#8 .p8 files commonly carry signing/authentication private keys,
    # including Apple service keys. A filename is only a possible exposure cue:
    # do not read, parse, or claim the contents are an unencrypted private key.
    # Require a nonempty basename stem; the global sample suffix guard applies.
    if name.endswith(".p8") and len(name) > len(".p8"):
        return ("high", "possible-pkcs8-private-key filename")
    # Require a basename stem for generic key/keystore extensions. Bare
    # extension-only filenames are too ambiguous for a high-severity cue.
    # Preserve the existing conservative private-key PEM filename checks.
    if (any(name.endswith(suffix) and len(name) > len(suffix)
            for suffix in _KEY_SUFFIXES) or _private_key_pem_name(name)):
        return ("high", "private-key-or-keystore filename")
    # Conventional downloaded Firebase Admin SDK service-account key names
    # include a short key identifier and a hex fingerprint. Require the full
    # filename shape rather than flagging all firebase*.json files.
    if _firebase_adminsdk_key_name(name):
        return ("high", "possible-firebase-adminsdk-key filename")
    if _service_account_json_name(name):
        return ("high", "possible-service-account-key filename")
    # A sidecar suffix alone (.db-wal, .sqlite-shm, etc.) is ambiguous.
    # Require a nonempty database stem, just as for ordinary database files.
    if any(name.endswith(suffix) and len(name) > len(suffix)
           for suffix in _SQLITE_SIDECAR_SUFFIXES):
        return ("medium", "possible-database-sidecar filename")
    # Extension-only names such as .sql, .db, or .backup are ambiguous.
    # Require a nonempty basename stem, including for compressed suffixes;
    # preserve the earlier explicit compressed-fixture exclusion.
    if any(name.endswith(suffix) and len(name) > len(suffix)
           for suffix in _EXPORT_SUFFIXES + _DATA_SUFFIXES):
        return ("medium", "data-export-or-backup filename")
    # Whole-token subject + export cues avoid broad substring matches in CSV names.
    if name.endswith(".csv") and _structured_data_export(name):
        return ("medium", "potential-personal-data-export filename")
    if _structured_data_export(name):
        return ("medium", "potential-structured-personal-data-export filename")
    if _archive_backup_candidate(name):
        return ("medium", "potential-backup-archive filename")
    if _compressed_log_stem(name):
        return ("low", "compressed-log filename")
    # Uncompressed numeric rotations are filename-only review cues, never
    # evidence of actual log content or secrets. Explicit fixtures are excluded.
    if _plain_rotated_log_stem(name):
        return ("low", "rotated-log filename")
    # A bare .log extension is not sufficient evidence of a log artifact.
    if any(name.endswith(suffix) and len(name) > len(suffix)
           for suffix in _LOG_SUFFIXES):
        return ("low", "log filename")
    return None



# Fail closed rather than buffering arbitrarily large Git-tracked path inventories.
# This is separate from the staged Git-index blob reader, which has its own cap.
MAX_TRACKED_PATH_OUTPUT_BYTES = 16 * 1024 * 1024
MAX_TRACKED_PATH_RECORDS = 100_000


def _tracked_paths(root) -> tuple[bytes, ...]:
    """Read tracked names from Git with bounded memory/time and sanitized errors."""
    try:
        process = subprocess.Popen(
            ["git", "-C", str(root), "ls-files", "-z"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except OSError as exc:
        raise CodeGuardError("Unable to enumerate Git-tracked file metadata.") from exc

    expired = threading.Event()

    def on_timeout():
        if process.poll() is None:
            expired.set()
            try:
                process.kill()
            except OSError:
                pass

    timer = None
    try:
        timer = threading.Timer(GIT_TIMEOUT_SECONDS, on_timeout)
        timer.daemon = True
        timer.start()
        if process.stdout is None:
            raise CodeGuardError("Unable to enumerate Git-tracked file metadata.")
        output = process.stdout.read(MAX_TRACKED_PATH_OUTPUT_BYTES + 1)
        if len(output) > MAX_TRACKED_PATH_OUTPUT_BYTES:
            raise CodeGuardError(
                "Git-tracked filename inventory exceeds the supported output limit."
            )
        process.wait()
        if expired.is_set() or process.returncode != 0:
            raise CodeGuardError("Unable to enumerate Git-tracked file metadata.")
        # Git -z always terminates each path with NUL. A missing terminator
        # or an empty interior record indicates malformed/truncated output;
        # never silently classify an incomplete inventory as a clean scan.
        if output and (not output.endswith(b"\0") or output.startswith(b"\0") or b"\0\0" in output):
            raise CodeGuardError("Malformed Git-tracked filename inventory.")
        # The byte cap alone still permits millions of tiny records. Check
        # before splitting so the path tuple and downstream findings stay bounded.
        if output.count(b"\0") > MAX_TRACKED_PATH_RECORDS:
            raise CodeGuardError(
                "Git-tracked filename inventory exceeds the supported record limit."
            )
        return tuple(output[:-1].split(b"\0")) if output else ()
    except (OSError, RuntimeError) as exc:
        raise CodeGuardError("Unable to enumerate Git-tracked file metadata.") from exc
    finally:
        if timer is not None:
            timer.cancel()
        if process.poll() is None:
            try:
                process.kill()
            except OSError:
                pass
            process.wait()
        if process.stdout is not None:
            process.stdout.close()


def run_git_path_checks(context: ScanContext, *, staged_only: bool = False):
    """Report tracked or staged artifact names without exposing any path bytes."""
    if context.git_root is None:
        return []
    if staged_only:
        paths = [path.encode("utf-8", "surrogateescape") for path in context.staged_paths]
    else:
        paths = _tracked_paths(context.git_root)

    findings = []
    for path in sorted(set(paths)):
        classification = _classify(path)
        if classification is None:
            continue
        severity, pattern = classification
        digest = hashlib.sha256(path).hexdigest()
        findings.append({
            "schema_version": SCHEMA_VERSION,
            "finding_id": "git-path-" + digest[:24],
            "rule_id": "KLY-GIT-001",
            "rule_version": "0.1.0",
            "title": "Review potentially sensitive Git-tracked artifact",
            "description": "Git contains a filename pattern associated with sensitive artifacts. Contents were not inspected.",
            "severity": severity,
            "confidence": "possible",
            "scope": "codeguard",
            "evidence": [{"type": "git-metadata", "summary": "A potentially sensitive filename is present in Git metadata."}],
            "remediation": "Inspect this artifact locally; remove unintended tracked data from Git and review history if needed.",
            "metadata": {"path_sha256": digest, "pattern": pattern},
            "created_at": "2026-10-20T00:00:00Z",
        })
    return findings


def scanner(*, staged_only: bool = False) -> Scanner:
    return Scanner("git-path-metadata", lambda context: run_git_path_checks(context, staged_only=staged_only))
