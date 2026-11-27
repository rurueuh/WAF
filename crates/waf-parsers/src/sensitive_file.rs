use crate::Detection;

const SEPARATORS: &[u8] = b"/\\=&?;";
const BACKUP_SUFFIX_START: &[u8] = b".~: \0";
const SSH_KEYS: &[&[u8]] = &[b"id_rsa", b"id_dsa", b"id_ecdsa", b"id_ed25519"];

const SECRET_DIRS: &[(&[u8], &str)] = &[
    (b".git", "sensitive-file/vcs"),
    (b".svn", "sensitive-file/vcs"),
    (b".hg", "sensitive-file/vcs"),
    (b".bzr", "sensitive-file/vcs"),
    (b".github", "sensitive-file/ci-config"),
    (b".gitlab-ci", "sensitive-file/ci-config"),
    (b".circleci", "sensitive-file/ci-config"),
    (b".docker", "sensitive-file/credentials"),
    (b".kube", "sensitive-file/credentials"),
    (b".azure", "sensitive-file/cloud-credentials"),
    (b".gem", "sensitive-file/credentials"),
    (b".m2", "sensitive-file/credentials"),
    (b".nuget", "sensitive-file/credentials"),
    (b".codex", "sensitive-file/credentials"),
    (b"_vti_pvt", "sensitive-file/credentials"),
    (b"_debugbar", "sensitive-file/debug-endpoint"),
];

const SECRET_FILES: &[(&[u8], &str)] = &[
    (b".git-credentials", "sensitive-file/credentials"),
    (b".gitignore", "sensitive-file/vcs"),
    (b".gitattributes", "sensitive-file/vcs"),
    (b".gitmodules", "sensitive-file/vcs"),
    (b".gitlab-ci.yml", "sensitive-file/ci-config"),
    (b".travis.yml", "sensitive-file/ci-config"),
    (b".drone.yml", "sensitive-file/ci-config"),
    (b".azure-pipelines.yml", "sensitive-file/ci-config"),
    (b"azure-pipelines.yml", "sensitive-file/ci-config"),
    (b"bitbucket-pipelines.yml", "sensitive-file/ci-config"),
    (b".npmrc", "sensitive-file/credentials"),
    (b".yarnrc", "sensitive-file/credentials"),
    (b".pypirc", "sensitive-file/credentials"),
    (b".netrc", "sensitive-file/credentials"),
    (b"_netrc", "sensitive-file/credentials"),
    (b".pgpass", "sensitive-file/credentials"),
    (b".my.cnf", "sensitive-file/credentials"),
    (b".s3cfg", "sensitive-file/credentials"),
    (b".boto", "sensitive-file/credentials"),
    (b".dockercfg", "sensitive-file/credentials"),
    (b".htpasswd", "sensitive-file/credentials"),
    (b".htaccess", "sensitive-file/server-config"),
    (b".wgetrc", "sensitive-file/credentials"),
    (b".msmtprc", "sensitive-file/credentials"),
    (b".esmtprc", "sensitive-file/credentials"),
    (b".composer-auth.json", "sensitive-file/credentials"),
    (b".credentials", "sensitive-file/credentials"),
    (b".auth.json", "sensitive-file/credentials"),
    (b"sftp.json", "sensitive-file/credentials"),
    (b"access_tokens.db", "sensitive-file/cloud-credentials"),
    (b"credentials.db", "sensitive-file/cloud-credentials"),
    (b"credentials.json", "sensitive-file/cloud-credentials"),
    (b"client_secrets.json", "sensitive-file/cloud-credentials"),
    (
        b"application_default_credentials.json",
        "sensitive-file/cloud-credentials",
    ),
    (b"service-account.json", "sensitive-file/cloud-credentials"),
    (b"service_account.json", "sensitive-file/cloud-credentials"),
    (
        b"service-account-key.json",
        "sensitive-file/cloud-credentials",
    ),
    (
        b"service-account-credentials.json",
        "sensitive-file/cloud-credentials",
    ),
    (
        b"serviceaccountkey.json",
        "sensitive-file/cloud-credentials",
    ),
    (
        b"firebase-adminsdk.json",
        "sensitive-file/cloud-credentials",
    ),
    (b"firebase-key.json", "sensitive-file/cloud-credentials"),
    (
        b"gcloud-service-key.json",
        "sensitive-file/cloud-credentials",
    ),
    (b"gcp-credentials.json", "sensitive-file/cloud-credentials"),
    (b"gcp-key.json", "sensitive-file/cloud-credentials"),
    (b"gcp-sa.json", "sensitive-file/cloud-credentials"),
    (
        b"gcp-service-account.json",
        "sensitive-file/cloud-credentials",
    ),
    (
        b"google-credentials.json",
        "sensitive-file/cloud-credentials",
    ),
    (b"google-key.json", "sensitive-file/cloud-credentials"),
    (
        b"google-service-account.json",
        "sensitive-file/cloud-credentials",
    ),
    (
        b"google-api-private-key.json",
        "sensitive-file/cloud-credentials",
    ),
    (b"google-services.json", "sensitive-file/cloud-credentials"),
    (
        b"azure-credentials.json",
        "sensitive-file/cloud-credentials",
    ),
    (b"az_credentials.json", "sensitive-file/cloud-credentials"),
    (b"keyfile.json", "sensitive-file/cloud-credentials"),
    (b"key.json", "sensitive-file/cloud-credentials"),
    (b"sa.json", "sensitive-file/cloud-credentials"),
    (b"vertex.json", "sensitive-file/cloud-credentials"),
    (b"azure.json", "sensitive-file/cloud-credentials"),
    (
        b"googleservice-info.plist",
        "sensitive-file/cloud-credentials",
    ),
    (b"nuget.config", "sensitive-file/credentials"),
    (b"cloud-config", "sensitive-file/app-config"),
    (b"private.pem", "sensitive-file/private-key"),
    (b"privkey.pem", "sensitive-file/private-key"),
    (b"key.pem", "sensitive-file/private-key"),
    (b"private.key", "sensitive-file/private-key"),
    (b"server.key", "sensitive-file/private-key"),
    (b"appsettings", "sensitive-file/app-config"),
    (b"launchsettings.json", "sensitive-file/app-config"),
    (b"local.settings.json", "sensitive-file/app-config"),
    (b"secrets.json", "sensitive-file/app-config"),
    (b"secrets.yml", "sensitive-file/app-config"),
    (b"secrets.yaml", "sensitive-file/app-config"),
    (b"user_secrets.yml", "sensitive-file/app-config"),
    (b"parameters.yml", "sensitive-file/app-config"),
    (b"database.yml", "sensitive-file/app-config"),
    (b"settings.py", "sensitive-file/app-config"),
    (b"docker-compose", "sensitive-file/app-config"),
    (b"laravel.log", "sensitive-file/log"),
    (b".ds_store", "sensitive-file/metadata"),
    (b".viminfo", "sensitive-file/history"),
    (b".lesshst", "sensitive-file/history"),
    (b".wget-hsts", "sensitive-file/history"),
    (b"server-status", "sensitive-file/server-info"),
    (b"server-info.php", "sensitive-file/server-info"),
    (b"info.php", "sensitive-file/phpinfo"),
    (b"pinfo.php", "sensitive-file/phpinfo"),
    (b"php-info.php", "sensitive-file/phpinfo"),
    (b"phpversion.php", "sensitive-file/phpinfo"),
];

const ACTUATOR_ENDPOINTS: &[&[u8]] = &[
    b"env",
    b"configprops",
    b"heapdump",
    b"threaddump",
    b"beans",
    b"mappings",
    b"jolokia",
    b"logfile",
    b"loggers",
    b"loggingconfig",
    b"httptrace",
    b"httpexchanges",
    b"caches",
    b"conditions",
    b"startup",
    b"shutdown",
    b"gateway",
];

const ARCHIVE_STEMS: &[&[u8]] = &[
    b"backup",
    b"backups",
    b"dump",
    b"db",
    b"database",
    b"site",
    b"www",
    b"web",
    b"wwwroot",
    b"htdocs",
    b"public_html",
    b"home",
    b"public",
    b"old",
];

const ARCHIVE_EXTENSIONS: &[&[u8]] = &[
    b".zip", b".tar", b".tar.gz", b".tgz", b".gz", b".rar", b".7z", b".bak", b".bz2", b".xz",
];

const PHP_BACKUP_SUFFIXES: &[&[u8]] = &[
    b".bak", b".old", b".save", b".orig", b".swp", b".txt", b".dist", b".copy", b"~",
];

pub fn detect(input: &[u8]) -> Detection {
    let mut prev: &[u8] = b"";
    let mut first = true;
    for segment in input.split(|b| SEPARATORS.contains(b)) {
        if segment.is_empty() {
            continue;
        }
        if let Some(signature) = classify(prev, segment, first) {
            return Detection {
                confidence: 90,
                signature,
            };
        }
        prev = segment;
        first = false;
    }
    Detection::NONE
}

fn classify(prev: &[u8], segment: &[u8], first: bool) -> Option<&'static str> {
    if named(segment, b".env") {
        return Some("sensitive-file/env");
    }
    if env_file(segment) {
        return Some("sensitive-file/env");
    }
    if named(segment, b"wp-config") {
        return Some("sensitive-file/wp-config");
    }
    if named(segment, b"web.config") {
        return Some("sensitive-file/web-config");
    }
    if SSH_KEYS.iter().any(|k| named(segment, k)) && (first || prev.eq_ignore_ascii_case(b".ssh")) {
        return Some("sensitive-file/ssh-key");
    }
    if prev.eq_ignore_ascii_case(b".aws")
        && (named(segment, b"credentials") || named(segment, b"config"))
    {
        return Some("sensitive-file/aws-credentials");
    }
    if prev.eq_ignore_ascii_case(b".config")
        && (segment.eq_ignore_ascii_case(b"gcloud") || segment.eq_ignore_ascii_case(b"codex"))
    {
        return Some("sensitive-file/cloud-credentials");
    }
    if prev.eq_ignore_ascii_case(b"actuator")
        && ACTUATOR_ENDPOINTS
            .iter()
            .any(|e| segment.eq_ignore_ascii_case(e))
    {
        return Some("sensitive-file/actuator");
    }
    if prev.eq_ignore_ascii_case(b"debug")
        && (segment.eq_ignore_ascii_case(b"vars") || segment.eq_ignore_ascii_case(b"pprof"))
    {
        return Some("sensitive-file/debug-endpoint");
    }
    if prev.eq_ignore_ascii_case(b"wp-content") && named(segment, b"debug.log") {
        return Some("sensitive-file/log");
    }
    if prev.eq_ignore_ascii_case(b"etc") && named(segment, b"local.xml") {
        return Some("sensitive-file/app-config");
    }
    if let Some((_, signature)) = SECRET_DIRS
        .iter()
        .find(|(d, _)| segment.eq_ignore_ascii_case(d))
    {
        return Some(signature);
    }
    if let Some((_, signature)) = SECRET_FILES.iter().find(|(n, _)| named(segment, n)) {
        return Some(signature);
    }
    if spring_config(segment) {
        return Some("sensitive-file/app-config");
    }
    if shell_history(segment) {
        return Some("sensitive-file/history");
    }
    if contains_ci(segment, b"phpinfo") {
        return Some("sensitive-file/phpinfo");
    }
    if sql_dump(segment) || archive_backup(segment) {
        return Some("sensitive-file/backup");
    }
    if php_source_backup(segment) {
        return Some("sensitive-file/source-backup");
    }
    None
}

fn named(segment: &[u8], name: &[u8]) -> bool {
    if segment.len() < name.len() || !segment[..name.len()].eq_ignore_ascii_case(name) {
        return false;
    }
    match segment.get(name.len()) {
        None => true,
        Some(b) => BACKUP_SUFFIX_START.contains(b),
    }
}

fn find_ci(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}

fn contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
    find_ci(haystack, needle).is_some()
}

fn env_file(segment: &[u8]) -> bool {
    const SUFFIX: &[u8] = b".env";
    segment.len() > SUFFIX.len()
        && segment[segment.len() - SUFFIX.len()..].eq_ignore_ascii_case(SUFFIX)
}

fn spring_config(segment: &[u8]) -> bool {
    const DASHED: &[u8] = b"application-";
    let rest = if named(segment, b"application") {
        &segment[b"application".len()..]
    } else if segment.len() > DASHED.len() && segment[..DASHED.len()].eq_ignore_ascii_case(DASHED) {
        &segment[DASHED.len()..]
    } else {
        return false;
    };
    [&b".properties"[..], b".yml", b".yaml"]
        .iter()
        .any(|ext| contains_ci(rest, ext))
}

fn shell_history(segment: &[u8]) -> bool {
    const SUFFIX: &[u8] = b"_history";
    segment.first() == Some(&b'.')
        && segment.len() > SUFFIX.len()
        && segment[segment.len() - SUFFIX.len()..].eq_ignore_ascii_case(SUFFIX)
}

fn occurrences_ci<'a>(segment: &'a [u8], ext: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    segment
        .windows(ext.len())
        .enumerate()
        .filter(move |(_, w)| w.eq_ignore_ascii_case(ext))
        .map(|(at, _)| at)
}

fn sql_dump(segment: &[u8]) -> bool {
    occurrences_ci(segment, b".sql")
        .any(|at| at > 0 && matches!(segment.get(at + 4), None | Some(b'.') | Some(b'~')))
}

fn archive_backup(segment: &[u8]) -> bool {
    ARCHIVE_STEMS.iter().any(|stem| {
        segment.len() > stem.len()
            && segment[..stem.len()].eq_ignore_ascii_case(stem)
            && ARCHIVE_EXTENSIONS
                .iter()
                .any(|ext| segment[stem.len()..].eq_ignore_ascii_case(ext))
    })
}

fn php_source_backup(segment: &[u8]) -> bool {
    occurrences_ci(segment, b".php").any(|at| {
        let rest = &segment[at + 4..];
        PHP_BACKUP_SUFFIXES
            .iter()
            .any(|s| rest.eq_ignore_ascii_case(s))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DEFAULT_THRESHOLD;

    fn hit(s: &[u8]) -> bool {
        detect(s).is_match(DEFAULT_THRESHOLD)
    }

    #[test]
    fn every_extension_occurrence_is_checked() {
        for p in [
            &b"/x.sqlite.sql"[..],
            b"/backup.sqlbak.sql.gz",
            b"/config.php.old.php.bak",
            b"/a.phpx.php~",
        ] {
            assert!(hit(p), "{}", String::from_utf8_lossy(p));
        }
        for p in [&b"/docs/x.sqlite"[..], b"/index.php", b"/a.phpx.php"] {
            assert!(!hit(p), "{}", String::from_utf8_lossy(p));
        }
    }

    #[test]
    fn secret_files_in_paths() {
        for p in [
            &b"/.env"[..],
            b"/.ENV",
            b"/app/.env.local",
            b"/.env.production",
            b"/.env~",
            b"/wp-config.php",
            b"/blog/wp-config.php.bak",
            b"/wp-config.php~",
            b"/wp-config.php.old",
            b"/wp-config.txt",
            b"/wp-config.bak",
            b"/web.config",
            b"/Web.Config::$DATA",
            b"/home/deploy/.ssh/id_rsa",
            b"/.ssh/id_ed25519.pub",
            b"/id_rsa",
            b"/.aws/credentials",
            b"/.aws/config",
            b"\\inetpub\\wwwroot\\web.config",
            b"/.env\0.png",
        ] {
            assert!(hit(p), "{:?}", String::from_utf8_lossy(p));
        }
    }

    #[test]
    fn common_scanner_probes() {
        for p in [
            &b"/.git/config"[..],
            b"/.git/HEAD",
            b"/www/.git/HEAD",
            b"/.git/refs/heads/main",
            b"/.git-credentials",
            b"/.gitmodules",
            b"/.svn/wc.db",
            b"/.github/workflows/deploy.yml",
            b"/.gitlab-ci.yml",
            b"/.circleci/config.yml",
            b"/bitbucket-pipelines.yml",
            b"/.npmrc",
            b"/.pypirc",
            b"/.netrc",
            b"/.pgpass",
            b"/.my.cnf",
            b"/.htpasswd",
            b"/.docker/config.json",
            b"/.azure/credentials",
            b"/.config/gcloud/credentials.db",
            b"/.config/sftp.json",
            b"/.vscode/sftp.json",
            b"/.codex/auth.json",
            b"/.m2/settings.xml",
            b"/credentials.json",
            b"/service-account.json",
            b"/serviceAccountKey.json",
            b"/firebase-adminsdk.json",
            b"/assets/other/service-account-credentials.json",
            b"/application_default_credentials.json",
            b"/android/app/google-services.json",
            b"/key.pem",
            b"/server.key",
            b"/appsettings.json",
            b"/appsettings.Production.json",
            b"/Properties/launchSettings.json",
            b"/application.properties",
            b"/application-prod.yml",
            b"/docker-compose.yml",
            b"/docker-compose.prod.yml",
            b"/app/config/parameters.yml",
            b"/app/etc/local.xml",
            b"/storage/logs/laravel.log",
            b"/wp-content/debug.log",
            b"/.bash_history",
            b"/.mysql_history",
            b"/.DS_Store",
            b"/phpinfo.php",
            b"/_profiler/phpinfo",
            b"/old_phpinfo.php",
            b"/info.php",
            b"/server-status",
            b"/actuator/env",
            b"/artemis/actuator/heapdump",
            b"/debug/vars",
            b"/debug/pprof",
            b"/dump.sql",
            b"/backup/db.sql",
            b"/database_backup.sql",
            b"/backup.tar.gz",
            b"/www.zip",
            b"/config.php.bak",
            b"/config.php~",
            b"/database.php.bak",
            b"/_vti_pvt/service.pwd",
            b"/production.env",
            b"/api/zzcanary-e7522967edc788e.env",
            b"/NuGet.Config",
            b"/.config/codex/auth.json",
            b"/cloud-config.yml",
            b"/vertex.json",
            b"/GoogleService-Info.plist",
            b"/_debugbar/open",
        ] {
            assert!(hit(p), "{:?}", String::from_utf8_lossy(p));
        }
    }

    #[test]
    fn secret_files_in_query_values() {
        for p in [
            &b"file=.env"[..],
            b"page=1&path=/var/www/.env",
            b"download=wp-config.php.bak",
            b"f=.aws/credentials",
            b"file=../../.git/config",
            b"download=backup.sql",
        ] {
            assert!(hit(p), "{:?}", String::from_utf8_lossy(p));
        }
    }

    #[test]
    fn signatures_name_the_file() {
        assert_eq!(detect(b"/.env").signature, "sensitive-file/env");
        assert_eq!(
            detect(b"/wp-config.php.old").signature,
            "sensitive-file/wp-config"
        );
        assert_eq!(
            detect(b"/web.config").signature,
            "sensitive-file/web-config"
        );
        assert_eq!(detect(b"/.ssh/id_rsa").signature, "sensitive-file/ssh-key");
        assert_eq!(
            detect(b"/.aws/credentials").signature,
            "sensitive-file/aws-credentials"
        );
        assert_eq!(detect(b"/.git/config").signature, "sensitive-file/vcs");
        assert_eq!(
            detect(b"/service-account.json").signature,
            "sensitive-file/cloud-credentials"
        );
        assert_eq!(detect(b"/dump.sql").signature, "sensitive-file/backup");
        assert_eq!(detect(b"/phpinfo.php").signature, "sensitive-file/phpinfo");
        assert_eq!(
            detect(b"/actuator/env").signature,
            "sensitive-file/actuator"
        );
    }

    #[test]
    fn benign_paths_that_only_contain_the_names() {
        for p in [
            &b"/static/app.env.js"[..],
            b"/docs/.environment",
            b"/.envrc-guide",
            b"/blog/web.config-tips",
            b"/blog/how-to-protect-your-.env-file",
            b"/api/getenv",
            b"/wp-config-sample-explained",
            b"/credentials",
            b"/aws/credentials",
            b"/ssh/id_rsa",
            b"/.ssh/known_hosts",
            b"q=how to hide .env files",
            b"",
        ] {
            assert!(!hit(p), "{:?}", String::from_utf8_lossy(p));
        }
    }

    #[test]
    fn benign_application_assets() {
        for p in [
            &b"/"[..],
            b"/favicon.ico",
            b"/robots.txt",
            b"/sitemap.xml",
            b"/manifest.json",
            b"/config.json",
            b"/static/config.json",
            b"/env.js",
            b"/sw.js",
            b"/service-worker.js",
            b"/main.js.map",
            b"/_next/static/chunks/main.js",
            b"/_nuxt/entry.js",
            b"/_app/immutable/entry/start.js",
            b"/assets/index-3f2a.js",
            b"/.well-known/acme-challenge/abc",
            b"/.well-known/security.txt",
            b"/actuator/health",
            b"/actuator/info",
            b"/debug",
            b"/api/debug/status",
            b"/docs/mysql-guide",
            b"/data.sqlite-explained",
            b"/api/github/repos",
            b"/blog/git-tips",
            b"/download/app.zip",
            b"/api/keys",
            b"/login",
            b"/admin",
            b"/swagger.json",
            b"/openapi.json",
            b"/applications/list",
            b"/api/application/status",
            b"/history",
            b"/index.php",
            b"/api/info",
            b"/static/app.env.js",
            b"/environment",
            b"/docs/dotenv",
            b"/api/env",
        ] {
            assert!(!hit(p), "{:?}", String::from_utf8_lossy(p));
        }
    }
}
