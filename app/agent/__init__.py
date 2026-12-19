"""Neacon Agent – schlanker Dienst für Windows und Linux.

Meldet Heartbeat und Inventar an einen Neacon Server und prüft als Standort-Probe die ihm
zugewiesenen Hosts und Dienste im Netz vor Ort. Verbindet sich nur ausgehend per HTTPS und
führt Skripte nur aus, wenn die Organisation sie eingeschaltet hat und der Auftrag vom Server signiert ist (ab 0.9.4).
"""
