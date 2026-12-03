// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux || (darwin && !ios)

package tailssh

import (
	"bytes"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestSSHKeyGen(t *testing.T) {
	dir := t.TempDir()
	keys, err := getTailscaleHostKeys(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	specs := supportedHostKeySpecs()
	// Private host keys must be readable by the owner only: 0600, not 0700,
	// which would allow the key directory to be walked into by others.
	for _, spec := range specs {
		fi, err := os.Stat(filepath.Join(dir, "ssh", "ssh_host_"+spec.typ+"_key"))
		if err != nil {
			t.Fatalf("stat host key: %v", err)
		}
		if got := fi.Mode().Perm(); got != 0600 {
			t.Errorf("host key %s mode = %o; want 0600", spec.typ, got)
		}
	}
	got := map[string]bool{}
	for _, k := range keys {
		got[k.PublicKey().Type()] = true
	}
	want := map[string]bool{
		ssh.KeyAlgoRSA:      true,
		ssh.KeyAlgoECDSA256: true,
		ssh.KeyAlgoED25519:  true,
	}
	if slices.Contains(ssh.SupportedAlgorithms().HostKeys, ssh.KeyAlgoMLDSA44) {
		want[ssh.KeyAlgoMLDSA44] = true
	}
	if slices.Contains(ssh.SupportedAlgorithms().HostKeys, ssh.KeyAlgoMLDSA44Ed25519) {
		want[ssh.KeyAlgoMLDSA44Ed25519] = true
		raw, err := os.ReadFile(filepath.Join(dir, "ssh", "ssh_host_mldsa44_ed25519_key"))
		if err != nil {
			t.Fatalf("read composite host key: %v", err)
		}
		block, _ := pem.Decode(raw)
		if block == nil || block.Type != "OPENSSH PRIVATE KEY" {
			t.Errorf("mldsa44_ed25519 PEM block = %v; want OPENSSH PRIVATE KEY", block)
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("keys = %v; want %v", got, want)
	}

	keys2, err := getTailscaleHostKeys(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != len(keys2) {
		t.Fatalf("second call returned %d keys; want %d", len(keys2), len(keys))
	}
	for i := range keys {
		if !bytes.Equal(keys[i].PublicKey().Marshal(), keys2[i].PublicKey().Marshal()) {
			t.Errorf("key %d (%s) changed on second call", i, keys[i].PublicKey().Type())
		}
	}

	// Verify authorized_keys strings round-trip for every generated key.
	for _, k := range keys {
		line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.PublicKey())))
		parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			t.Errorf("ParseAuthorizedKey(%s): %v", k.PublicKey().Type(), err)
			continue
		}
		if !bytes.Equal(parsed.Marshal(), k.PublicKey().Marshal()) {
			t.Errorf("ParseAuthorizedKey(%s) round-trip mismatch", k.PublicKey().Type())
		}
	}
}

func TestHostKeyHandshake(t *testing.T) {
	dir := t.TempDir()
	keys, err := getTailscaleHostKeys(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	byType := map[string]ssh.PublicKey{}
	for _, k := range keys {
		byType[k.PublicKey().Type()] = k.PublicKey()
	}

	for _, spec := range supportedHostKeySpecs() {
		t.Run(spec.typ, func(t *testing.T) {
			serverCfg := &ssh.ServerConfig{NoClientAuth: true}
			for _, k := range keys {
				serverCfg.AddHostKey(k)
			}

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			serverErr := make(chan error, 1)
			go func() {
				c1, err := ln.Accept()
				if err != nil {
					serverErr <- err
					return
				}
				defer c1.Close()
				sc, chans, reqs, err := ssh.NewServerConn(c1, serverCfg)
				if err == nil {
					go ssh.DiscardRequests(reqs)
					go func() {
						for ch := range chans {
							ch.Reject(ssh.Prohibited, "test")
						}
					}()
					defer sc.Close()
				}
				serverErr <- err
			}()

			c2, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c2.Close()

			var gotKey ssh.PublicKey
			clientCfg := &ssh.ClientConfig{
				User:              "testuser",
				HostKeyAlgorithms: []string{spec.algo},
				HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
					gotKey = key
					return nil
				},
			}
			cc, _, _, err := ssh.NewClientConn(c2, ln.Addr().String(), clientCfg)
			if err != nil {
				t.Fatalf("NewClientConn(%s): %v (server: %v)", spec.algo, err, <-serverErr)
			}
			cc.Close()
			if err := <-serverErr; err != nil {
				t.Fatalf("NewServerConn(%s): %v", spec.algo, err)
			}
			wantKey := byType[gotKey.Type()]
			if wantKey == nil || !bytes.Equal(gotKey.Marshal(), wantKey.Marshal()) {
				t.Errorf("negotiated key type %q did not match generated host key", gotKey.Type())
			}
		})
	}
}
