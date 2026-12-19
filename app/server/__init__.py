"""Neacon Server – zentrale, selbst gehostete Mehrbenutzer-Plattform (ab 0.7.0).

Modularer Monolith: Web/API (``app.server.app``) und Monitoring-Worker
(``app.server.worker``) sind getrennte Prozesse, teilen sich aber Code und
PostgreSQL-Datenbank.
"""
