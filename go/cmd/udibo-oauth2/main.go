// Command udibo-oauth2 runs a development identity provider and manages signing keys.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/internal/devidp"
	"github.com/udibo/oauth2/go/internal/jsonobject"
)

const keygenUsage = "udibo-oauth2 oidc keygen [--alg algorithm]"
const rotateUsage = "udibo-oauth2 oidc rotate --keys file --token-lifetime seconds [--alg algorithm] [--out file] [--stdout]"
const usage = devidp.Usage + "\n" + keygenUsage + "\n" + rotateUsage

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr, time.Now); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run(args []string, out, info io.Writer, now oauth2.Clock) error {
	if len(args) == 1 && (args[0] == "--version" || args[0] == "-V") {
		version := "(devel)"
		if build, ok := debug.ReadBuildInfo(); ok && build.Main.Version != "" {
			version = build.Main.Version
		}
		_, err := fmt.Fprintln(out, "udibo-oauth2", version)
		return err
	}
	if slices.Contains(args, "--help") || slices.Contains(args, "-h") {
		help := usage
		if len(args) >= 2 {
			switch strings.Join(args[:2], " ") {
			case "idp dev":
				help = devidp.Usage
			case "oidc keygen":
				help = keygenUsage
			case "oidc rotate":
				help = rotateUsage
			}
		}
		_, err := fmt.Fprintln(out, help)
		return err
	}
	if len(args) >= 2 && args[0] == "idp" && args[1] == "dev" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		// Restore normal signal handling once the first signal starts the drain.
		unregister := context.AfterFunc(ctx, stop)
		defer unregister()
		defer stop()
		return devidp.Run(ctx, args[2:], out, info, now)
	}
	if len(args) < 2 || args[0] != "oidc" {
		return errors.New(usage)
	}
	opts := flag.NewFlagSet("oidc", flag.ContinueOnError)
	// The flag package's default diagnostics can echo a pasted private JWK.
	opts.SetOutput(io.Discard)
	alg := opts.String("alg", "", "signing algorithm")
	switch args[1] {
	case "keygen":
		if err := opts.Parse(args[2:]); err != nil || opts.NArg() != 0 {
			return errors.New("invalid oidc keygen arguments")
		}
		key, err := oauth2.GenerateSigningKey(*alg)
		if err != nil {
			return errors.New("could not generate key for requested algorithm")
		}
		if err := json.NewEncoder(out).Encode(key); err != nil {
			return err
		}
		_, err = fmt.Fprintf(info, "Generated a private %s signing key. Store stdout in your issuer's secret store.\n", key.Algorithm)
		return err
	case "rotate":
		keys := opts.String("keys", "", "input key set file")
		dest := opts.String("out", "", "output key set file")
		stdout := opts.Bool("stdout", false, "print private keys")
		lifetime := opts.String("token-lifetime", "", "maximum token lifetime in seconds")
		if err := opts.Parse(args[2:]); err != nil || opts.NArg() != 0 {
			return errors.New("invalid oidc rotate arguments")
		}
		secs, err := strconv.ParseUint(*lifetime, 10, 32)
		if err != nil || secs == 0 || secs > 315360000 || strconv.FormatUint(secs, 10) != *lifetime {
			return errors.New("token lifetime must be a positive whole number of seconds up to 315360000")
		}
		if !fileArgument(*keys) || (*dest != "" && !fileArgument(*dest)) || (*dest == "" && !*stdout) {
			return errors.New("supply an input key file and an explicit output file or --stdout")
		}
		return rotate(*keys, *dest, *stdout, *alg, time.Duration(secs)*time.Second, out, info, now)
	default:
		return errors.New(usage)
	}
}
func fileArgument(name string) bool {
	s := strings.TrimSpace(name)
	return s != "" && !strings.HasPrefix(s, "{") && !strings.HasPrefix(s, "[") && !strings.HasPrefix(s, "--")
}

type keySet struct {
	Current  []json.RawMessage `json:"current"`
	Previous []json.RawMessage `json:"previous"`
}

func parseSet(data []byte) (keySet, error) {
	data = bytes.TrimSpace(data)
	var set keySet
	if len(data) == 0 {
		return set, errors.New("empty key file")
	}
	current := json.RawMessage(data)
	if data[0] == '{' {
		obj, err := jsonobject.Decode(data)
		if err != nil {
			return set, errors.New("invalid issuer key file")
		}
		if obj["current"] != nil {
			current = obj["current"]
			if p := obj["previous"]; p != nil && (json.Unmarshal(p, &set.Previous) != nil || set.Previous == nil) {
				return set, errors.New("previous must be an array")
			}
		}
	}
	if len(current) > 0 && current[0] == '[' {
		if err := json.Unmarshal(current, &set.Current); err != nil {
			return set, errors.New("invalid current key array")
		}
	} else {
		set.Current = []json.RawMessage{current}
	}
	if len(set.Current) == 0 {
		return set, errors.New("missing current signing keys")
	}
	return set, nil
}

func rotate(source, dest string, stdout bool, alg string, lifetime time.Duration, out, info io.Writer, now oauth2.Clock) error {
	var original os.FileInfo
	if dest != "" {
		// Serialize writers before reading. A failed or interrupted command never
		// replaces an existing key set with a partial document.
		lockPath := dest + ".lock"
		lock, err := os.OpenFile(lockPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return fmt.Errorf("unable to acquire output file lock %s: another rotation is writing this file, or one that crashed left the lock behind; remove it once no rotation is running", lockPath)
		}
		defer os.Remove(lockPath)
		if err = lock.Close(); err != nil {
			return errors.New("unable to close output file lock")
		}
		fi, err := os.Lstat(dest)
		original = fi
		if err != nil && !os.IsNotExist(err) {
			return errors.New("unable to inspect output path")
		}
		if fi != nil && fi.Mode()&os.ModeSymlink != 0 {
			return errors.New("--out is a symlink; pass the path of the file itself")
		}
		if fi != nil && !fi.Mode().IsRegular() {
			return errors.New("--out must be a regular file or a new path")
		}
	}
	input, err := os.Open(source)
	if err != nil {
		return errors.New("could not open input key file")
	}
	defer input.Close()
	const maxBytes = 8 << 20
	data, err := io.ReadAll(io.LimitReader(input, maxBytes+1))
	if err != nil || len(data) > maxBytes {
		return errors.New("could not read key set within the size limit")
	}
	set, err := parseSet(data)
	if err != nil {
		return err
	}
	current := make([]jose.JSONWebKey, 0, len(set.Current))
	previous := make([]jose.JSONWebKey, 0, len(set.Previous))
	for i, raw := range set.Current {
		key, err := oauth2.ImportSigningKey(raw)
		if err != nil {
			return currentKeyError(source, i, raw)
		}
		current = append(current, key)
	}
	for _, raw := range set.Previous {
		var key jose.JSONWebKey
		if err := json.Unmarshal(raw, &key); err != nil {
			return errors.New("invalid previous key")
		}
		if key.KeyID == "" || key.Algorithm == "" {
			imported, err := oauth2.ImportSigningKey(raw)
			if err != nil {
				return errors.New("missing previous key metadata")
			}
			key = imported
		}
		previous = append(previous, key)
	}
	if _, err := oauth2.NewRotatingSigningKeys(current, previous); err != nil {
		return errors.New("invalid signing key set")
	}
	if alg == "" {
		alg = current[0].Algorithm
	}
	index := slices.IndexFunc(current, func(k jose.JSONWebKey) bool { return k.Algorithm == alg })
	if index < 0 {
		return errors.New("no current key for requested algorithm")
	}
	replacement, err := oauth2.GenerateSigningKey(alg)
	if err != nil {
		return errors.New("could not generate replacement key")
	}
	set.Previous = append([]json.RawMessage{set.Current[index]}, set.Previous...)
	set.Current[index], err = json.Marshal(replacement)
	if err != nil {
		return errors.New("could not encode replacement key")
	}
	contents, err := json.MarshalIndent(set, "", "  ")
	if err != nil {
		return errors.New("could not encode rotated key set")
	}
	contents = append(contents, '\n')
	if stdout {
		if _, err := out.Write(contents); err != nil {
			return err
		}
	}
	var reset string
	if dest != "" {
		if err := writePrivately(dest, contents); err != nil {
			return err
		}
		if original != nil {
			current, err := os.Stat(dest)
			if err != nil {
				return err
			}
			reset = changedPermissions(original, current)
		}
	}
	earliest := now().UTC().Add(lifetime + 5*time.Minute).Format("2006-01-02T15:04:05.000Z")
	_, err = fmt.Fprintf(info, "Rotated %s. Keep the previous key until at least %s, counting the token lifetime and five-minute allowance from the last instance to stop signing with it.\n", alg, earliest)
	if err == nil && reset != "" {
		_, err = fmt.Fprintf(info, "The rewritten key file is private to this user (mode 600); it had %s. Restore what the service that reads it needs.\n", reset)
	}
	return err
}

// Report only a supported algorithm name. JWK import errors can contain input.
func currentKeyError(source string, index int, raw json.RawMessage) error {
	fields, err := jsonobject.Decode(raw)
	if err != nil {
		return errors.New("invalid current private key")
	}
	var alg string
	if value, ok := fields["alg"]; ok {
		if json.Unmarshal(value, &alg) != nil || !slices.Contains(oauth2.SigningAlgorithms(), alg) {
			return errors.New("invalid current signing algorithm")
		}
	} else {
		var kty, crv string
		_ = json.Unmarshal(fields["kty"], &kty)
		_ = json.Unmarshal(fields["crv"], &crv)
		switch {
		case kty == "RSA":
			alg = "RS256"
		case kty == "EC" && crv == "P-256":
			alg = "ES256"
		default:
			return fmt.Errorf("%s current[%d] has no alg; add the key's \"alg\"", source, index)
		}
	}
	return fmt.Errorf("the key to rotate is not a valid %s private JWK", alg)
}

func writePrivately(dest string, data []byte) error {
	temp, err := os.CreateTemp(filepath.Dir(dest), ".oidc-keys-*")
	if err != nil {
		return errors.New("could not create private output file")
	}
	defer os.Remove(temp.Name())
	if _, err = temp.Write(data); err == nil {
		err = temp.Sync()
	}
	if closeErr := temp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return errors.New("could not write private output file")
	}
	if err = os.Rename(temp.Name(), dest); err != nil {
		return errors.New("could not replace output file")
	}
	return nil
}
