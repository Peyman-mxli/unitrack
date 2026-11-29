# Lesson 08 — Registration routes and REST APIs

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/routes/auth_routes.py)

## Learning objectives
Understand the relevant technology, trace its use in UniTrack, explain the security implications and practice safely.

A Flask route associates a URL and HTTP method with a function. The auth Blueprint has /auth as its prefix, so the JSON route is POST /auth/register. The browser uses /auth/register-page. REST-style endpoints exchange structured request and response data, typically JSON.

### Registration sequence
1. Parse JSON with request.get_json(silent=True); reject missing or invalid data.
2. Validate required fields and normalize the selected role.
3. Apply password policy and validate the role-bound registration code.
4. Hash the password with scrypt; create the account with commit=False.
5. Assign its public user ID, consume the code in the same transaction and commit.
6. Return a JSON response with account metadata, not its password hash.

HTTP 201 means created; 400 means malformed or unacceptable input; 403 means permission denied; 500 is an unexpected server error. The browser form and API must enforce the same core authorization rules. JSON endpoints are not automatically protected merely by using POST.

### Practice
In a disposable test environment use the Flask test client or Postman to submit missing fields and an invalid code; assert that no account is created. Use an administrator-issued test code for the valid path and confirm a second submission is rejected. Never share active registration codes or use real account data in examples.

### Check your understanding
Q: Why use jsonify? A: It serializes a Python structure into a JSON HTTP response.
Q: Why commit user creation and code consumption together? A: Atomicity.
Q: Is a user-selected role trustworthy? A: No, compare it to server-authorized code.

## Actual source excerpt
From `app/routes/auth_routes.py`, lines 731–760 at the reviewed source revision. This excerpt is not necessarily a standalone runnable program.

```python
@auth_bp.route("/register", methods=["POST"])
def register():
    """
    Register a new user through JSON API.

    IMPORTANT RULE:
    Every role requires a valid university-issued validation code.
    """

    data = request.get_json(silent=True)

    if not data:
        return jsonify({"success": False, "error": "Invalid JSON"}), 400

    is_valid, validation_error = validate_registration_fields(data)

    if not is_valid:
        return jsonify({"success": False, "error": validation_error}), 400

    role = normalize_role(data.get("role", "estudiante"))
    password_error = new_password_error(data.get("password"))
    if password_error:
        return jsonify({"success": False, "error": password_error}), 400

    validation_code_text = str(data.get("validation_code")).strip()

    valid, validation_code_object, error = validate_code_for_use(
        validation_code_text,
        selected_role=role
    )
```

## Further study
- [Python documentation](https://docs.python.org/3/)
- [Flask documentation](https://flask.palletsprojects.com/)
- [SQLAlchemy documentation](https://docs.sqlalchemy.org/)

[Return to course index](README.md)
