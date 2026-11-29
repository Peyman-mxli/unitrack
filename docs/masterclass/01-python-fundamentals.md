# Lesson 01 — Python fundamentals used in UniTrack

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/models/user_model.py)

## Learning objectives
Understand the relevant technology, trace its use in UniTrack, explain the security implications and practice safely.

Python is the main backend language. UniTrack uses modules, imports, variables, functions, classes, inheritance, decorators, exceptions, strings, dictionaries, lists, sets, loops and conditional logic.

### Walk through the source
The User class models a persistent identity. The method below receives self, the current instance. The condition checks whether the ORM has assigned an integer primary key; None means no identifier has been assigned. str() converts the integer to text, zfill(4) pads it to at least four digits, and the f-string interpolates the result. For example, ID 42 becomes UT-UPBC-0042. The public identifier is not an authentication credential.

Other Python concepts in this project: imports load reusable modules; return passes a value to the caller; type annotations document expected types; exceptions communicate invalid inputs; dictionaries represent structured payloads; decorators such as @login_required wrap functions with behavior. SQLAlchemy model inheritance connects Python objects to relational storage.

### Practice
In a Python shell, evaluate str(42).zfill(4), then repeat with 10001. Write a function that returns None for an absent ID. Explain why a public ID alone must never authorize a campus scan.

### Check your understanding
Q: What is self? A: The current instance of a class.
Q: Does zfill truncate a five-digit number? A: No.
Q: Why split code across modules? A: To isolate responsibilities, simplify testing, and reuse functions.

## Actual source excerpt
From `app/models/user_model.py`, lines 113–125 at the reviewed source revision. This excerpt is not necessarily a standalone runnable program.

```python
    def generate_user_id_code(self):
        """
        Generate the permanent UniTrack public user ID.

        Example:
        UT-UPBC-0001
        """
        if self.id is None:
            return None

        return f"UT-UPBC-{str(self.id).zfill(4)}"

    def ensure_user_id_code(self):
```

## Further study
- [Python documentation](https://docs.python.org/3/)
- [Flask documentation](https://flask.palletsprojects.com/)
- [SQLAlchemy documentation](https://docs.sqlalchemy.org/)

[Return to course index](README.md)
