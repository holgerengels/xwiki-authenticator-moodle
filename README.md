# XWiki Moodle Authenticator

XWiki authentication service (`moodleauth`) authenticating against Moodle's Mobile Web Service API (`moodle_mobile_app`).

## Behavior

- **Global XWiki Users:** Valid Moodle credentials find or create a global user (`xwiki:XWiki.<username>`) in the main wiki, with a fallback to local XWiki authentication for local administrator accounts.
- **Profile Sync:** Non-blank `firstname` and `lastname` fields from Moodle (`core_webservice_get_site_info`) are synchronized to `first_name` and `last_name` on the XWiki user profile.
- **Global Group Sync (`lfs-*`):** Enrolled Moodle courses (`core_enrol_get_users_courses`) whose course ID (`idnumber`) starts with `lfs-` (e.g. `lfs-mathe`, `lfs-physik`) are synchronized to global groups in the main wiki (e.g. `xwiki:XWiki.lfs-mathe`, `xwiki:XWiki.lfs-physik`). Unenrollment removes the user from the corresponding `XWiki.lfs-*` group on next login while leaving all non-`lfs-*` groups untouched.

## Build & Installation

```bash
mvn clean test package
```

Copy `target/authenticator-moodle-1.0-SNAPSHOT.jar` to `WEB-INF/lib/` of the XWiki installation and restart XWiki.

## Command-Line Test

To test authentication, profile lookup, and `lfs-*` group detection interactively (prompts for the password without echoing it to shell history):

```bash
mvn -q compile exec:java \
  -Dexec.mainClass=de.zsl_bw.xwiki.authenticator_moodle.MoodleAuthenticator \
  -Dexec.args="<moodle-username>"
```

