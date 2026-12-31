# src/schedule_manager/models/impl/__init__.py
"""The dialect-specific half of the models.

The ORM layer is dialect-neutral: ``models/base.py`` and ``models/schedule.py``
declare Python-side behaviour and the storage-independent shape of the columns.
What a particular database has to be told — the statements that create the
tables and their indexes, and the migration the backend CLI applies — belongs to
that database, so it lives one level down, under ``impl/<dialect>/``.

Only PostgreSQL is implemented, because it is the one supported deployment
backend: ``impl/postgres/schema.py`` owns the statements, ``impl/postgres/
migration.py`` owns their order and the named migration, and
``impl/postgres/__init__.py`` is the import surface for both.
"""
