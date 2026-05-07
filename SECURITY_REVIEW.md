# Security Review — bisho/GoogleApiPython3x

**Scan Date:** 2026-05-07  
**Scan Type:** At-Rest Codebase Security Review  
**Branch:** `master`  

## Summary

| # | Severity | Location | Title |
|---|----------|----------|-------|
| 1 | CRITICAL | `oauth2client/client.py:204-229` | Arbitrary Code Execution via unsafe `__import__` in `Credentials.new_from_json()` |
| 2 | HIGH | `oauth2client/django_orm.py:45,68` / `oauth2client/appengine.py:214` | Arbitrary Code Execution via `pickle.loads()` on untrusted data |
| 3 | HIGH | `apiclient/http.py:236-253` | Arbitrary Code Execution via unsafe `__import__` in `MediaUpload.new_from_json()` |

---

## Finding 1: Arbitrary Code Execution via `Credentials.new_from_json()`

**Severity:** CRITICAL  
**Location:** `oauth2client/client.py:204-229`  
**Verified:** Yes

### Description

The `Credentials.new_from_json()` classmethod deserializes credentials from JSON and uses Python's `__import__()` with attacker-controlled `_module` and `_class` fields to dynamically load and instantiate arbitrary classes. There is no allowlist or validation of the module/class being imported.

### Vulnerable Code

```python
@classmethod
def new_from_json(cls, s):
    data = simplejson.loads(s)
    module = data['_module']
    try:
        m = __import__(module)
    except ImportError:
        module = module.replace('.apiclient', '')
        m = __import__(module)
    m = __import__(module, fromlist=module.split('.')[:-1])
    kls = getattr(m, data['_class'])
    from_json = getattr(kls, 'from_json')
    return from_json(s)
```

### Attack Path

1. Attacker gains write access to the credential storage backend (file on disk, App Engine datastore, memcache, or Django database).
2. Attacker injects a crafted JSON credential with `_module` pointing to a module with dangerous side effects and `_class` pointing to a class with a `from_json` classmethod that can be abused (or the import itself triggers code execution via module `__init__`).
3. When the application loads credentials (e.g., on user login, token refresh, or at startup), `Credentials.new_from_json()` is called.
4. The `__import__()` call loads the attacker-specified module, achieving arbitrary code execution.

### Impact

Full remote code execution on the application server. The attacker can steal secrets, pivot to other internal services, exfiltrate data, or completely compromise the application.

### Evidence

- `oauth2client/client.py:219` — `__import__(module)` with user-controlled `module`
- `oauth2client/file.py:81` — `Credentials.new_from_json(content)` reads from file
- `oauth2client/multistore_file.py:390` — `Credentials.new_from_json(...)` from JSON file
- `oauth2client/appengine.py:283,356,447` — Called with datastore/memcache data

### Remediation

Implement an allowlist of permitted module/class combinations:

```python
_ALLOWED_CREDENTIALS_CLASSES = {
    ('oauth2client.client', 'OAuth2Credentials'),
    ('oauth2client.client', 'AccessTokenCredentials'),
    ('oauth2client.client', 'SignedJwtAssertionCredentials'),
    ('oauth2client.appengine', 'AppAssertionCredentials'),
}

@classmethod
def new_from_json(cls, s):
    data = simplejson.loads(s)
    module = data['_module']
    class_name = data['_class']
    if (module, class_name) not in _ALLOWED_CREDENTIALS_CLASSES:
        raise ValueError(
            'Unauthorized credential class: %s.%s' % (module, class_name))
    # ... proceed with import
```

---

## Finding 2: Arbitrary Code Execution via `pickle.loads()` on Untrusted Data

**Severity:** HIGH  
**Location:** `oauth2client/django_orm.py:45,68` and `oauth2client/appengine.py:214`  
**Verified:** Yes

### Description

The Django ORM integration (`CredentialsField` and `FlowField`) and the App Engine integration (`FlowProperty`) deserialize data from databases using `pickle.loads()` without any integrity verification. Python pickle deserialization is a well-known arbitrary code execution vector.

### Vulnerable Code

**Django ORM (`oauth2client/django_orm.py:40-45`):**
```python
def to_python(self, value):
    if value is None:
        return None
    if isinstance(value, oauth2client.client.Credentials):
        return value
    return pickle.loads(base64.b64decode(value))
```

**App Engine (`oauth2client/appengine.py:211-214`):**
```python
def make_value_from_datastore(self, value):
    if value is None:
        return None
    return pickle.loads(value)
```

### Attack Path

1. Attacker gains write access to the database (SQL injection in another part of the application, compromised admin panel, direct DB access, or a separate IDOR vulnerability).
2. Attacker inserts a crafted base64-encoded pickle payload into the `CredentialsField` or `FlowField` column in the Django database, or a raw pickle payload into the App Engine datastore.
3. When the application reads any model instance containing these fields, Django's `to_python()` or App Engine's `make_value_from_datastore()` calls `pickle.loads()`.
4. The malicious pickle payload executes arbitrary code (e.g., `os.system('...')`).

### Impact

Full remote code execution on the application server. Since pickle can instantiate arbitrary objects and call arbitrary functions, the attacker has complete control over the server process.

### Evidence

- `oauth2client/django_orm.py:45` — `pickle.loads(base64.b64decode(value))` for credentials
- `oauth2client/django_orm.py:68` — `pickle.loads(base64.b64decode(value))` for flows
- `oauth2client/appengine.py:214` — `pickle.loads(value)` for AppEngine Flow objects

### Remediation

Replace pickle serialization with JSON-based serialization:

```python
def to_python(self, value):
    if value is None:
        return None
    if isinstance(value, oauth2client.client.Credentials):
        return value
    # Use safe JSON deserialization instead of pickle
    return Credentials.new_from_json(base64.b64decode(value).decode())
```

For the Flow objects where JSON serialization is not available, implement HMAC-signed pickle:

```python
import hmac, hashlib

def make_value_from_datastore(self, value):
    if value is None:
        return None
    signature = value[:32]
    payload = value[32:]
    expected_sig = hmac.new(SECRET_KEY, payload, hashlib.sha256).digest()
    if not hmac.compare_digest(signature, expected_sig):
        raise ValueError("Tampered pickle data detected")
    return pickle.loads(payload)
```

---

## Finding 3: Arbitrary Code Execution via `MediaUpload.new_from_json()`

**Severity:** HIGH  
**Location:** `apiclient/http.py:236-253`  
**Verified:** Yes

### Description

The `MediaUpload.new_from_json()` classmethod uses the same unsafe `__import__` pattern as `Credentials.new_from_json()`. It dynamically imports a module and instantiates a class based on `_module` and `_class` fields from JSON data, without any validation or allowlisting.

### Vulnerable Code

```python
@classmethod
def new_from_json(cls, s):
    data = simplejson.loads(s)
    module = data['_module']
    m = __import__(module, fromlist=module.split('.')[:-1])
    kls = getattr(m, data['_class'])
    from_json = getattr(kls, 'from_json')
    return from_json(s)
```

### Attack Path

1. Application serializes an `HttpRequest` with a resumable upload to JSON for later resumption (using `HttpRequest.to_json()`).
2. Attacker tampers with the stored JSON (e.g., if stored in a file, database, or cache).
3. When the application resumes the request via `HttpRequest.from_json()`, it calls `MediaUpload.new_from_json(d['resumable'])` at line 923.
4. The tampered `_module` and `_class` fields cause `__import__` to load an arbitrary module and call its `from_json` method, achieving code execution.

### Impact

Remote code execution if the serialized request data can be tampered with. The attacker gains full control of the application process.

### Evidence

- `apiclient/http.py:249-253` — `__import__(module, ...)` with JSON-controlled module name
- `apiclient/http.py:921-923` — `MediaUpload.new_from_json(d['resumable'])` called from `HttpRequest.from_json()`

### Remediation

Add an allowlist of permitted MediaUpload subclasses:

```python
_ALLOWED_MEDIA_CLASSES = {
    ('apiclient.http', 'MediaFileUpload'),
    ('apiclient.http', 'MediaIoBaseUpload'),
    ('apiclient.http', 'MediaInMemoryUpload'),
}

@classmethod
def new_from_json(cls, s):
    data = simplejson.loads(s)
    module = data['_module']
    class_name = data['_class']
    if (module, class_name) not in _ALLOWED_MEDIA_CLASSES:
        raise ValueError(
            'Unauthorized MediaUpload class: %s.%s' % (module, class_name))
    m = __import__(module, fromlist=module.split('.')[:-1])
    kls = getattr(m, class_name)
    from_json = getattr(kls, 'from_json')
    return from_json(s)
```

---

## Root Cause Analysis

All three findings stem from the same architectural weakness: **trusting serialized data from storage backends without integrity verification or type validation**. The library assumes that any data it reads from files, databases, or caches was written by itself and hasn't been tampered with. This assumption breaks when:

- Storage backends are shared or accessible to other applications
- Another vulnerability grants write access to the storage
- The storage medium itself is compromised

## Recommendations

1. **Implement class allowlists** for all dynamic import patterns (`new_from_json` methods).
2. **Replace pickle with JSON** for all credential and flow serialization.
3. **Add HMAC integrity checks** to serialized data to detect tampering.
4. **Consider signing stored credentials** with an application-specific secret before writing to storage.
