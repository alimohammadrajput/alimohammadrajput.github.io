/* AMRajput.sec - CCNA Subnet Calculator & Filterable Ports Reference */
(function () {
  var PORTS = [
    { port: '20/21', proto: 'TCP', svc: 'FTP', note: 'File transfer (cleartext credentials)' },
    { port: '22', proto: 'TCP', svc: 'SSH', note: 'Encrypted remote shell & SFTP' },
    { port: '23', proto: 'TCP', svc: 'Telnet', note: 'Unencrypted remote shell (legacy)' },
    { port: '25', proto: 'TCP', svc: 'SMTP', note: 'Email routing between mail servers' },
    { port: '53', proto: 'TCP/UDP', svc: 'DNS', note: 'Domain name resolution & zone transfers' },
    { port: '67/68', proto: 'UDP', svc: 'DHCP', note: 'Dynamic IP assignment' },
    { port: '80', proto: 'TCP', svc: 'HTTP', note: 'Unencrypted web traffic' },
    { port: '110', proto: 'TCP', svc: 'POP3', note: 'Mail retrieval (cleartext)' },
    { port: '123', proto: 'UDP', svc: 'NTP', note: 'Network time sync (crucial for SOC logs)' },
    { port: '143', proto: 'TCP', svc: 'IMAP', note: 'Mail sync (cleartext)' },
    { port: '161/162', proto: 'UDP', svc: 'SNMP', note: 'Network monitoring & traps' },
    { port: '443', proto: 'TCP', svc: 'HTTPS', note: 'TLS-encrypted web traffic' },
    { port: '445', proto: 'TCP', svc: 'SMB', note: 'Windows file shares & lateral movement' },
    { port: '3306', proto: 'TCP', svc: 'MySQL', note: 'Database server default port' },
    { port: '3389', proto: 'TCP/UDP', svc: 'RDP', note: 'Windows Remote Desktop' },
    { port: '8080', proto: 'TCP', svc: 'HTTP-Alt', note: 'Web proxies & dev apps' }
  ];

  function esc(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }

  function ipToInt(ip) {
    var p = ip.trim().split('.');
    if (p.length !== 4) return null;
    var val = 0;
    for (var i = 0; i < 4; i++) {
      if (!/^\d+$/.test(p[i])) return null;
      var n = parseInt(p[i], 10);
      if (n < 0 || n > 255) return null;
      val = ((val << 8) + n) >>> 0;
    }
    return val >>> 0;
  }

  function intToIp(n) {
    return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
  }

  window.calcSubnet = function () {
    var ipEl = document.getElementById('subIp');
    var cidrEl = document.getElementById('subCidr');
    var out = document.getElementById('subOut');
    if (!ipEl || !cidrEl || !out) return;
    var rawIp = ipEl.value.trim();
    var rawCidr = cidrEl.value.trim();
    if (rawIp.indexOf('/') !== -1) {
      var parts = rawIp.split('/'); if (parts.length > 2) { out.textContent = 'Enter a valid IPv4 address (e.g. 192.168.10.45) and CIDR prefix (0-32).'; return; }
      rawIp = parts[0].trim();
      if (parts[1] !== '') {
        rawCidr = parts[1].trim();
        cidrEl.value = rawCidr;
      }
    }
    var ipInt = ipToInt(rawIp);
    var prefix = /^\d+$/.test(rawCidr) ? parseInt(rawCidr, 10) : NaN;
    if (ipInt === null || isNaN(prefix) || prefix < 0 || prefix > 32) {
      out.textContent = 'Enter a valid IPv4 address (e.g. 192.168.10.45) and CIDR prefix (0-32).';
      return;
    }
    var mask = prefix === 0 ? 0 : ((0xFFFFFFFF << (32 - prefix)) >>> 0);
    var wildcard = (~mask) >>> 0;
    var network = (ipInt & mask) >>> 0;
    var broadcast = (network | wildcard) >>> 0;
    var total = Math.pow(2, 32 - prefix);
    var usable = prefix >= 31 ? total : Math.max(0, total - 2);
    var firstHost = prefix >= 31 ? network : (network + 1) >>> 0;
    var lastHost = prefix >= 31 ? broadcast : (broadcast - 1) >>> 0;

    out.textContent =
      'Network     : ' + intToIp(network) + '/' + prefix + '\n' +
      'Subnet Mask : ' + intToIp(mask) + '\n' +
      'Wildcard    : ' + intToIp(wildcard) + '\n' +
      'Broadcast   : ' + intToIp(broadcast) + '\n' +
      'Usable Range: ' + intToIp(firstHost) + ' - ' + intToIp(lastHost) + '\n' +
      'Usable Hosts: ' + usable.toLocaleString();
  };

  window.filterPorts = function () {
    var qEl = document.getElementById('portSearch');
    var body = document.getElementById('portRows');
    if (!body) return;
    var q = qEl ? qEl.value.trim().toLowerCase() : '';
    var rows = PORTS.filter(function (p) {
      if (!q) return true;
      return (p.port + ' ' + p.proto + ' ' + p.svc + ' ' + p.note).toLowerCase().indexOf(q) !== -1;
    });
    if (!rows.length) {
      body.innerHTML = '<tr><td colspan="4" class="muted">No matching ports found.</td></tr>';
      return;
    }
    body.innerHTML = rows.map(function (p) {
      return '<tr><td><code>' + esc(p.port) + '</code></td><td>' + esc(p.proto) + '</td><td><strong>' + esc(p.svc) + '</strong></td><td class="muted">' + esc(p.note) + '</td></tr>';
    }).join('');
  };

  document.addEventListener('DOMContentLoaded', function () {
    window.calcSubnet();
    window.filterPorts();
  });
})();
