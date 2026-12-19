// file-server-commands.ts — 根据文件 HTTP/FTP URL 生成目标机可直接执行的下载命令。
export interface DownloadCommandItem {
  label: string;
  command: string;
}

export interface DownloadCommandGroup {
  title: string;
  items: DownloadCommandItem[];
}

export interface DownloadCommandInput {
  fileName: string;
  httpURL?: string;
  ftpURL?: string;
  ftpHost?: string;
  ftpPort?: number;
  username?: string;
  password?: string;
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

function parseFTP(raw?: string): { host: string; port: number; base: string } | null {
  if (!raw) return null;
  try {
    const u = new URL(raw);
    const port = Number(u.port) || 21;
    return { host: u.hostname, port, base: `ftp://${u.hostname}:${port}/` };
  } catch {
    return null;
  }
}

function pickFTPHost(input: DownloadCommandInput, parsed: { host: string } | null): string {
  if (input.ftpHost) return input.ftpHost;
  if (parsed) return parsed.host;
  return "HOST";
}

function pickFTPPort(input: DownloadCommandInput, parsed: { port: number } | null): number {
  if (input.ftpPort) return input.ftpPort;
  if (parsed) return parsed.port;
  return 21;
}

export function buildDownloadCommands(input: DownloadCommandInput): DownloadCommandGroup[] {
  const name = input.fileName;
  const qName = shellQuote(name);
  const username = (input.username ?? "").trim();
  const password = input.password ?? "";
  const creds = username ? { user: username, pass: password || "<PASSWORD>" } : null;
  const groups: DownloadCommandGroup[] = [];

  if (input.httpURL) {
    const url = input.httpURL;
    const wgetAuth = creds ? `--user=${shellQuote(creds.user)} --password=${shellQuote(creds.pass)} ` : "";
    const curlAuth = creds ? `-u ${shellQuote(`${creds.user}:${creds.pass}`)} ` : "";
    groups.push({
      title: "HTTP 下载",
      items: [
        { label: "wget", command: `wget ${wgetAuth}-O ${qName} ${shellQuote(url)}` },
        { label: "curl", command: `curl ${curlAuth}-fsSL -o ${qName} ${shellQuote(url)}` },
        {
          label: "PowerShell",
          command: `Invoke-WebRequest -Uri ${shellQuote(url)} -OutFile ${shellQuote(name)}`,
        },
        {
          label: "certutil",
          command: `certutil -urlcache -split -f ${shellQuote(url)} ${shellQuote(name)}`,
        },
        {
          label: "Python",
          command: `python -c "import urllib.request; urllib.request.urlretrieve(${shellQuote(url)}, ${shellQuote(name)})"`,
        },
      ],
    });
  }

  if (input.ftpURL) {
    const url = input.ftpURL;
    const parsed = parseFTP(input.ftpURL);
    const host = pickFTPHost(input, parsed);
    const port = pickFTPPort(input, parsed);
    const base = parsed ? parsed.base : `ftp://${host}:${port}/`;
    const wgetAuth = creds ? `--user=${shellQuote(creds.user)} --password=${shellQuote(creds.pass)} ` : "";
    const curlAuth = creds ? `-u ${shellQuote(`${creds.user}:${creds.pass}`)} ` : "";
    const lftp = creds
      ? `lftp -u ${shellQuote(`${creds.user},${creds.pass}`)} -e ${shellQuote(`get ${name}; bye`)} ${shellQuote(base)}`
      : `lftp -e ${shellQuote(`get ${name}; bye`)} ${shellQuote(base)}`;
    const login = creds
      ? `f.login(${JSON.stringify(creds.user)}, ${JSON.stringify(creds.pass)})`
      : "f.login('anonymous', 'anonymous@')";
    const ftplib =
      `python -c "from ftplib import FTP; f=FTP(); f.connect(${JSON.stringify(host)}, ${port}, 10); ` +
      `${login}; f.retrbinary(${JSON.stringify(`RETR ${name}`)}, open(${JSON.stringify(name)}, 'wb').write); f.quit()"`;
    groups.push({
      title: "FTP 下载",
      items: [
        { label: "wget", command: `wget ${wgetAuth}-O ${qName} ${shellQuote(url)}` },
        { label: "curl", command: `curl ${curlAuth}-o ${qName} ${shellQuote(url)}` },
        { label: "lftp", command: lftp },
        { label: "Python ftplib", command: ftplib },
      ],
    });
  }

  return groups;
}
