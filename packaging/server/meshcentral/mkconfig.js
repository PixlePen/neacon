// Erzeugt meshcentral-data/config.json aus den Umgebungsvariablen von Neacon (bei jedem Start).
const fs = require('fs');
const u = new URL(process.env.NEACON_PUBLIC_URL);
const port = parseInt(u.port || (u.protocol === 'https:' ? '443' : '80'), 10);
const cfg = {
  settings: {
    cert: u.hostname,
    port: 4430,
    aliasPort: port,
    redirPort: 0,
    tlsOffload: true,          // TLS endet bei Caddy bzw. Nginx Proxy Manager
    WANonly: true,
    selfUpdate: false,
    // Agenten prüfen den TLS-Fingerabdruck nicht (der wechselt mit jedem Let's-Encrypt-Zertifikat),
    // die Server-Identität prüfen sie weiterhin über das Agenten-Zertifikat von MeshCentral.
    ignoreAgentHashCheck: true,
    agentPing: 30,             // hält WebSockets durch Proxys offen (NPM schließt nach 60 s Stille)
    browserPing: 30,
    mpsPort: 0,
    allowLoginToken: false,
    allowFraming: false,
    cookieIpCheck: false,
    maxInvalidLogin: { time: 10, count: 10, coolofftime: 30 }
  },
  domains: {
    '': { title: 'Neacon', newAccounts: false, loginKey: [process.env.NEACON_MESH_LOGIN_KEY + 'root'] },
    mesh: {
      title: 'Neacon Fernwartung',
      title2: 'Nolden.Tech',
      newAccounts: false,
      loginKey: [process.env.NEACON_MESH_LOGIN_KEY],   // ohne ?key= keine Anmeldeseite – Techniker nutzen Neacon
      userConsentFlags: 71,                           // immer: Hinweis bei Bildschirm/Terminal/Dateien + Symbolleiste
      agentInviteCodes: false,
      novnc: false, mstsc: false, ssh: false,
      agentCustomization: {
        displayName: 'Neacon Fernwartung',
        description: 'Fernwartung durch Nolden.Tech',
        companyName: 'Nolden.Tech',
        serviceName: 'NeaconRemote'
      }
    }
  }
};
fs.mkdirSync('meshcentral-data', { recursive: true });
fs.writeFileSync('meshcentral-data/config.json', JSON.stringify(cfg, null, 2), { mode: 0o600 });
console.log('Neacon: MeshCentral-Konfiguration für ' + u.hostname + ':' + port + '/mesh/ geschrieben.');
