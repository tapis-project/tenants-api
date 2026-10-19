# Change Log
All notable changes to this project will be documented in this file.

## 26Q4.0
### Breaking Changes:
- Image builds on `tapis/flaskbase:26.4.0` (Python 3.12, tapipy/tapisservice 26.4.0);
  was flaskbase 1.9.0 (Python 3.8).

### New features:
- `FLASKBASE_TAG` build arg: `make test FLASKBASE_TAG=latest` builds and tests against a
  locally built flaskbase (tapipy-tapisservice `make build-flask-local`).

### Bug fixes:
- From tapisservice 26.4.0: resilient tenant cache (boot retry, failed reloads keep the
  cached list) and self-healing service tokens.
- Test image uses pytest 8; pytest 5.1 does not run on Python 3.10+.


## 26Q3
### Breaking Changes:
- None.

### New features:
- None.

### Bug fixes:
- None.


## 26Q2
### Breaking Changes:
- None.

### New features:
- None.

### Bug fixes:
- None.


## 26Q1
### Breaking Changes:
- None.

### New features:
- Add notifications service to default list of primary site services

### Bug fixes:
- None.


## 25Q4
### Breaking Changes:
- None.

### New features:
- None.

### Bug fixes:
- Fix for tenants being unable to get access token for itself


## 1.9.0 - 2025-07-07
### Breaking Changes:
- None.

### New features:
- None.

### Bug fixes:
- Update flaskbase to 1.9.0


## 1.8.4 - 2025-06-20
Updated to 1.8.4 flaskbase

### Breaking Changes:
- None.

### New features:
- None.

### Bug fixes:
- Update tapisservice
- Added back jwt=dummy on logic for initialization of tenants service


## 1.8.3 - 2025-04-09
Updated to 1.8.3 flaskbase

### Breaking Changes:
- None.

### New features:
- None.

### Bug fixes:
- Update tapisservice
- Fixing some issues with OpenAPI v3 Spec servers stanza validation


## 1.8.1 - 2025-04-20
Versions moved from 1.8.0 -> 1.8.2 -> 1.8.1 (sorry!)  
Small release for OIDC tapisservice update

### Breaking Changes:
- None.

### New features:
- None.

### Bug fixes:
- Update tapisservice.


## 1.8.2 - 2025-04-04
Small release for CI and to update CHANGELOG.

### Breaking Changes:
- None.

### New features:
- None.

### Bug fixes:
- None.


## 1.3.0 - 2023-03-12
This small release collects two bug fixes that were previously released as patch versions to 1.2.x.

### Breaking Changes:
- None.

### New features:
- None.

### Bug fixes:
- Change Tenants API to use the `service_site_id` when storing the primary site record
whenever `ensure_primary_site_present` is True. See issue #5 for more details. (originally released in 1.2.1)
- Additionally, use `service_site_id` when storing the `admin` and `dev` tenant records. (originally released
in 1.2.2)


## 1.2.2 - 2022-09-313
This release fixes an issue with the 1.2.1 release where the `service_site_id` was not used to generate the
`admin` and `dev` tenan records.

### Breaking Changes:
- None.

### New features:
- None.

### Bug fixes:
- This release corrects the approach used in 1.2.1 to update Tenants API to use the `service_site_id` when storing 
the primary site record whenever `ensure_primary_site_present` is True. With this update, it also uses the 
`service_site_id` when storing the `admin` and `dev` tenant records.


## 1.2.1 - 2022-08-30
This release changes Tenants API to use the `service_site_id` when storing the primary site
record whenever `ensure_primary_site_present` is True.

### Breaking Changes:
- None.

### New features:
- None.

### Bug fixes:
- This release changes Tenants API to use the `service_site_id` when storing the primary site record
whenever `ensure_primary_site_present` is True. See issue #5 for more details. 


## 1.2.0 - 2022-05-30
There were no major updates in this release.

### Breaking Changes:
- None.

### New features:
- None.

### Bug fixes:
- None.


## 1.1.0 - 2022-03-01
This release converts the Tenats API to using the new `tapipy-tapisservice` plugin-based 
Tapis Python SDK and makes updates necessary for supporting deployment automation provided
by the Tapis Deployer project.

### Breaking Changes:
- None.

### New features:
- Convert Tenants API to using the new `tapis/flaskbase-plugins` image.
- Support the initial version of the Tapis Deployer deployment automation. 

### Bug fixes:
- None.


## 1.0.0 - 2021-07-31
Initial production release of the Tapis Tenants API with support for managing the sites
and tenants within a distributed Tapis installation.

For more details, please see the documentations: https://tapis.readthedocs.io/en/latest/technical/authentication.html

Live-docs: https://tapis-project.github.io/live-docs/

### Breaking Changes:
- Initial release.

### New features:
- Initial release.

### Bug fixes:
- None.


## 0.1.0 - 2019-10-20 (target)
### Added
- Initial alpha release.

### Changed
- No change.

### Removed
- No change.
