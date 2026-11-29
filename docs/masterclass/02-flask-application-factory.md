# Lesson 02 — Flask application factory and startup

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/run.py)

## Learning objectives
Understand the relevant technology, trace its use in UniTrack, explain the security implications and practice safely.

Flask is the HTTP web framework. The startup chain is run.py → create_app() in app/__init__.py → configuration, database, login manager, registered blueprints, security hooks and route dispatch. The factory pattern allows separately configured application instances for testing and development.

### Walk through startup
os.path.dirname(__file__) locates the entry script. abspath turns this into an absolute path. sys.path makes the app package importable. create_app() returns the configured Flask instance. The __name__ guard runs the development server only when run.py is executed directly; importing it instead exposes the WSGI application to tools such as Gunicorn. HOST and PORT default to 127.0.0.1 and 5000. Debug comes from configuration and should be off in production.

In app/__init__.py, inspect Flask(__name__), app.config.from_object(Config), db.init_app, LoginManager, Migrate, blueprint registration, request hooks and response headers. LoginManager's user_loader resolves an authenticated user ID. A blueprint groups endpoints without making each module a separate server.

### Practice
From the project root and activated virtual environment run python run.py; open http://127.0.0.1:5000. Stop with Ctrl+C. Read app/__init__.py and trace how a request reaches auth_routes.py. Do not expose a debug server publicly.

### Check your understanding
Q: Why use an application factory? A: Configuration, dependency initialization and test isolation.
Q: Is 127.0.0.1 reachable from another computer? A: Not directly; it is loopback.
Q: Is Flask's development server suitable for production? A: No.

## Actual source excerpt
From `run.py`, lines 1–14 at the reviewed source revision. This excerpt is not necessarily a standalone runnable program.

```python
import sys
import os

# 🔥 FIX: ensure project root is in Python path
PROJECT_ROOT = os.path.abspath(os.path.dirname(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app import create_app

app = create_app()

if __name__ == "__main__":
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "5000")), debug=app.config.get("DEBUG", False))
```

## Further study
- [Python documentation](https://docs.python.org/3/)
- [Flask documentation](https://flask.palletsprojects.com/)
- [SQLAlchemy documentation](https://docs.sqlalchemy.org/)

[Return to course index](README.md)
