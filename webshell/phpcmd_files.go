package webshell

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	// POSIX shells enforce MAX_ARG_STRLEN (128 KiB per argument), and the shell
	// wrapper adds quoting/URL-encoding overhead; 32 KiB raw (~44 KiB base64)
	// leaves comfortable headroom while reducing target round trips.
	phpCmdPosixChunkSize = 32 * 1024
	// Windows cmd.exe command lines are capped around 8191 chars. PowerShell
	// scripts are sent as -EncodedCommand (UTF-16LE base64, ~2.67x script size),
	// so keep raw data chunks small (1 KiB).
	phpCmdWindowsChunkSize = 1024
)

func phpCmdB64(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

func phpCmdWindowsCommand(script string) string {
	script = "$ProgressPreference='SilentlyContinue';" + script
	codes := utf16.Encode([]rune(script))
	raw := make([]byte, len(codes)*2)
	for i, c := range codes {
		raw[2*i] = byte(c)
		raw[2*i+1] = byte(c >> 8)
	}
	// -EncodedCommand avoids cmd.exe/Go/ProcessBuilder command-line quoting
	// pitfalls and keeps the command ASCII-only.
	return "powershell -NoProfile -NonInteractive -EncodedCommand " + base64.StdEncoding.EncodeToString(raw)
}

func (c *phpCmdClient) ensurePlatform(ctx context.Context) string {
	if c == nil {
		return "unix"
	}
	switch strings.ToLower(strings.TrimSpace(c.platform)) {
	case "windows", "windows_nt", "win32":
		c.platform = "windows"
		return "windows"
	case "linux", "darwin", "unix", "freebsd", "openbsd":
		c.platform = "unix"
		return "unix"
	}
	out, err := c.exec(ctx, "echo CTFP_OS:%OS%")
	if err == nil && strings.Contains(strings.ToLower(out), "windows_nt") {
		c.platform = "windows"
		return "windows"
	}
	c.platform = "unix"
	return "unix"
}

func phpCmdCheckError(out string, err error) error {
	if err != nil {
		return err
	}
	// PowerShell serializes error records as CLIXML when stderr is redirected;
	// ignore benign progress records/noise but surface actual error records.
	if strings.Contains(out, "<Objs Version=") && strings.Contains(out, `<S S="Error">`) {
		return fmt.Errorf("目标 PowerShell 命令执行失败: %s", snippet(out, 160))
	}
	if msg, ok := extractMarker(out, errMarker); ok {
		if msg == "" {
			msg = "目标命令执行失败"
		}
		return errors.New(msg)
	}
	return nil
}

func phpCmdCheckOK(out string) error {
	if err := phpCmdCheckError(out, nil); err != nil {
		return err
	}
	if !strings.Contains(out, okMarker) {
		return fmt.Errorf("操作响应格式异常: %s", snippet(out, 160))
	}
	return nil
}

// Write uploads data through the command channel in small argv-safe chunks.
func (c *phpCmdClient) Write(ctx context.Context, path string, data []byte, appendMode bool) (int, error) {
	platform := c.ensurePlatform(ctx)
	chunkSize := phpCmdPosixChunkSize
	if platform == "windows" {
		chunkSize = phpCmdWindowsChunkSize
	}
	if c.chunkOverride > 0 && platform != "windows" {
		chunkSize = c.chunkOverride
	}
	pathB64 := phpCmdB64(path)
	if len(data) == 0 {
		if err := c.writeCmdChunk(ctx, platform, pathB64, "", 0, appendMode); err != nil {
			return 0, err
		}
		return 0, nil
	}
	total := 0
	for off := 0; off < len(data); off += chunkSize {
		end := off + chunkSize
		if end > len(data) {
			end = len(data)
		}
		chunk := data[off:end]
		if err := c.writeCmdChunk(ctx, platform, pathB64, base64.StdEncoding.EncodeToString(chunk), len(chunk), appendMode || off > 0); err != nil {
			return total, err
		}
		total += len(chunk)
	}
	return total, nil
}

func (c *phpCmdClient) writeCmdChunk(ctx context.Context, platform, pathB64, dataB64 string, size int, appendMode bool) error {
	var command string
	if platform == "windows" {
		command = phpCmdWindowsWriteCommand(pathB64, dataB64, appendMode)
	} else {
		command = phpCmdPosixWriteCommand(pathB64, dataB64, size, appendMode)
	}
	out, err := c.exec(ctx, command)
	if err != nil {
		return err
	}
	if merr := phpCmdCheckError(out, nil); merr != nil {
		return merr
	}
	if _, ok := extractIntMarker(out); !ok {
		return fmt.Errorf("写入响应格式异常: %s", snippet(out, 160))
	}
	return nil
}

func phpCmdPosixWriteCommand(pathB64, dataB64 string, size int, appendMode bool) string {
	redirect := ">"
	if appendMode {
		redirect = ">>"
	}
	return "p=$(printf '%s' '" + pathB64 + "' | base64 -d); " +
		"if printf '%s' '" + dataB64 + "' | base64 -d " + redirect + " \"$p\"; " +
		"then echo CTFP_INT:" + strconv.Itoa(size) + "; else echo CTFP_ERR:写入文件失败; fi"
}

func phpCmdWindowsWriteCommand(pathB64, dataB64 string, appendMode bool) string {
	write := "[IO.File]::WriteAllBytes($p,$b)"
	if appendMode {
		write = "$fs=[IO.File]::Open($p,[IO.FileMode]::Append);$fs.Write($b,0,$b.Length);$fs.Close()"
	}
	script := "$p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + pathB64 + "'));" +
		"$b=[Convert]::FromBase64String('" + dataB64 + "');" +
		write + ";Write-Output ('CTFP_INT:'+$b.Length)"
	return phpCmdWindowsCommand(script)
}

// Read returns up to max bytes from offset using base64 output markers.
func (c *phpCmdClient) Read(ctx context.Context, path string, offset, max int64) ([]byte, bool, error) {
	if offset < 0 {
		offset = 0
	}
	if max <= 0 || max > MaxFileChunk {
		max = MaxFileChunk
	}
	platform := c.ensurePlatform(ctx)
	pathB64 := phpCmdB64(path)
	var command string
	if platform == "windows" {
		command = phpCmdWindowsReadCommand(pathB64, offset, max)
	} else {
		command = phpCmdPosixReadCommand(pathB64, offset, max)
	}
	out, err := c.exec(ctx, command)
	if err != nil {
		return nil, false, err
	}
	if merr := phpCmdCheckError(out, nil); merr != nil {
		return nil, false, merr
	}
	data, err := parsePhpCmdB64Payload(out)
	if err != nil {
		return nil, false, err
	}
	truncated := int64(len(data)) > max
	if truncated {
		data = data[:max]
	}
	return data, truncated, nil
}

func phpCmdPosixReadCommand(pathB64 string, offset, max int64) string {
	limit := max + 1
	return "p=$(printf '%s' '" + pathB64 + "' | base64 -d); " +
		"if [ ! -f \"$p\" ]; then echo CTFP_ERR:文件不存在或不是普通文件; else " +
		"echo CTFP_B64_BEGIN; tail -c +" + strconv.FormatInt(offset+1, 10) + " \"$p\" | head -c " +
		strconv.FormatInt(limit, 10) + " | base64; echo; echo CTFP_B64_END; fi"
}

func phpCmdWindowsReadCommand(pathB64 string, offset, max int64) string {
	limit := max + 1
	script := "$p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + pathB64 + "'));" +
		"if(-not (Test-Path -LiteralPath $p -PathType Leaf)){Write-Output 'CTFP_ERR:文件不存在或不是普通文件'}else{" +
		"$fs=[IO.File]::OpenRead($p);$null=$fs.Seek(" + strconv.FormatInt(offset, 10) + ",[IO.SeekOrigin]::Begin);" +
		"$buf=[byte[]]::new(" + strconv.FormatInt(limit, 10) + ");$n=$fs.Read($buf,0,$buf.Length);$fs.Close();" +
		"Write-Output 'CTFP_B64_BEGIN';Write-Output ([Convert]::ToBase64String($buf,0,$n));Write-Output 'CTFP_B64_END'}"
	return phpCmdWindowsCommand(script)
}

func parsePhpCmdB64Payload(out string) ([]byte, error) {
	const begin, end = "CTFP_B64_BEGIN", "CTFP_B64_END"
	i := strings.Index(out, begin)
	j := strings.LastIndex(out, end)
	if i < 0 || j < 0 || j < i {
		return nil, fmt.Errorf("读取响应格式异常: %s", snippet(out, 160))
	}
	payload := out[i+len(begin) : j]
	cleaned := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		}
		return r
	}, payload)
	if cleaned == "" {
		return []byte{}, nil
	}
	data, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil {
		data, err = base64Decode(cleaned)
	}
	if err != nil {
		return nil, fmt.Errorf("解析文件内容失败: %w", err)
	}
	return data, nil
}

// List lists a directory through shell glob + per-entry metadata lines.
func (c *phpCmdClient) List(ctx context.Context, dir string) ([]FileEntry, error) {
	platform := c.ensurePlatform(ctx)
	dirB64 := phpCmdB64(dir)
	var command string
	if platform == "windows" {
		command = phpCmdWindowsListCommand(dirB64)
	} else {
		command = phpCmdPosixListCommand(dirB64)
	}
	out, err := c.exec(ctx, command)
	if err != nil {
		return nil, err
	}
	if merr := phpCmdCheckError(out, nil); merr != nil {
		return nil, merr
	}
	if !strings.Contains(out, "CTFP_LIST_END") {
		return nil, fmt.Errorf("列目录响应格式异常: %s", snippet(out, 160))
	}
	entries := []FileEntry{}
	for _, line := range strings.Split(out, "\n") {
		idx := strings.Index(line, "CTFP_L:")
		if idx < 0 {
			continue
		}
		parts := strings.SplitN(strings.TrimSpace(line[idx+len("CTFP_L:"):]), "|", 4)
		if len(parts) < 4 {
			continue
		}
		size, _ := strconv.ParseInt(parts[1], 10, 64)
		mtime, _ := strconv.ParseInt(parts[2], 10, 64)
		nameBytes, derr := base64.StdEncoding.DecodeString(parts[3])
		if derr != nil || len(nameBytes) == 0 {
			continue
		}
		mod := ""
		if mtime > 0 {
			mod = time.Unix(mtime, 0).Format(time.RFC3339)
		}
		entries = append(entries, FileEntry{
			Name: string(nameBytes), Size: size, IsDir: parts[0] == "d", ModTime: mod,
		})
	}
	return entries, nil
}

func phpCmdPosixListCommand(dirB64 string) string {
	return "p=$(printf '%s' '" + dirB64 + "' | base64 -d); " +
		"if [ ! -d \"$p\" ]; then echo CTFP_ERR:无法列出目录; else " +
		"for f in \"$p\"/* \"$p\"/.[!.]* \"$p\"/..?*; do [ -e \"$f\" ] || continue; n=${f##*/}; " +
		"if [ -d \"$f\" ]; then t=d; s=0; else t=f; s=$(wc -c < \"$f\" 2>/dev/null || echo 0); fi; " +
		"m=$(stat -c %Y \"$f\" 2>/dev/null || echo 0); b=$(printf '%s' \"$n\" | base64 | tr -d '\\n'); " +
		"printf 'CTFP_L:%s|%s|%s|%s\\n' \"$t\" \"$s\" \"$m\" \"$b\"; done; fi; echo CTFP_LIST_END"
}

func phpCmdWindowsListCommand(dirB64 string) string {
	script := "$p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + dirB64 + "'));" +
		"if(-not (Test-Path -LiteralPath $p -PathType Container)){Write-Output 'CTFP_ERR:无法列出目录'}else{" +
		"Get-ChildItem -LiteralPath $p -Force | ForEach-Object {" +
		"$t=if($_.PSIsContainer){'d'}else{'f'};$s=if($_.PSIsContainer){0}else{$_.Length};" +
		"$m=[int64]([DateTimeOffset]$_.LastWriteTimeUtc).ToUnixTimeSeconds();" +
		"$b=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($_.Name));" +
		"Write-Output ('CTFP_L:'+$t+'|'+$s+'|'+$m+'|'+$b)}};" +
		"Write-Output 'CTFP_LIST_END'"
	return phpCmdWindowsCommand(script)
}

func (c *phpCmdClient) Mkdir(ctx context.Context, dir string) error {
	platform := c.ensurePlatform(ctx)
	dirB64 := phpCmdB64(dir)
	var command string
	if platform == "windows" {
		script := "$p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + dirB64 + "'));" +
			"try{New-Item -ItemType Directory -Path $p -Force | Out-Null;Write-Output 'CTFP_OK'}catch{Write-Output 'CTFP_ERR:创建目录失败'}"
		command = phpCmdWindowsCommand(script)
	} else {
		command = "p=$(printf '%s' '" + dirB64 + "' | base64 -d); if mkdir -p \"$p\"; then echo CTFP_OK; else echo CTFP_ERR:创建目录失败; fi"
	}
	out, err := c.exec(ctx, command)
	if err != nil {
		return err
	}
	return phpCmdCheckOK(out)
}

func (c *phpCmdClient) Rename(ctx context.Context, src, dst string) error {
	platform := c.ensurePlatform(ctx)
	srcB64, dstB64 := phpCmdB64(src), phpCmdB64(dst)
	var command string
	if platform == "windows" {
		script := "$a=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + srcB64 + "'));" +
			"$b=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + dstB64 + "'));" +
			"try{Move-Item -LiteralPath $a -Destination $b -Force -ErrorAction Stop;Write-Output 'CTFP_OK'}catch{Write-Output 'CTFP_ERR:重命名失败'}"
		command = phpCmdWindowsCommand(script)
	} else {
		command = "a=$(printf '%s' '" + srcB64 + "' | base64 -d); b=$(printf '%s' '" + dstB64 + "' | base64 -d); " +
			"if [ ! -e \"$a\" ]; then echo CTFP_ERR:源文件不存在; elif mv -- \"$a\" \"$b\"; then echo CTFP_OK; else echo CTFP_ERR:重命名失败; fi"
	}
	out, err := c.exec(ctx, command)
	if err != nil {
		return err
	}
	return phpCmdCheckOK(out)
}

func (c *phpCmdClient) Delete(ctx context.Context, path string) error {
	platform := c.ensurePlatform(ctx)
	pathB64 := phpCmdB64(path)
	var command string
	if platform == "windows" {
		script := "$p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + pathB64 + "'));" +
			"if(-not (Test-Path -LiteralPath $p)){Write-Output 'CTFP_ERR:路径不存在'}else{" +
			"try{Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction Stop;Write-Output 'CTFP_OK'}catch{Write-Output 'CTFP_ERR:删除失败'}}"
		command = phpCmdWindowsCommand(script)
	} else {
		command = "p=$(printf '%s' '" + pathB64 + "' | base64 -d); " +
			"if [ ! -e \"$p\" ] && [ ! -L \"$p\" ]; then echo CTFP_ERR:路径不存在; elif rm -rf -- \"$p\"; then echo CTFP_OK; else echo CTFP_ERR:删除失败; fi"
	}
	out, err := c.exec(ctx, command)
	if err != nil {
		return err
	}
	return phpCmdCheckOK(out)
}
