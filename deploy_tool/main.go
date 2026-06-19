package main

import (
	"io"
	"log"
	"os"
	"path/filepath"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

func main() {
	if len(os.Args) < 3 {
		log.Fatal("Usage: go run main.go <run|upload> <cmd|path> [remotePath]")
	}
	mode := os.Args[1]

	config := &ssh.ClientConfig{
		User: "wazuhadmin",
		Auth: []ssh.AuthMethod{
			ssh.Password("fWGGuwQSf0mFaTQmfglF"),
		},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}

	client, err := ssh.Dial("tcp", "10.200.131.63:22", config)
	if err != nil {
		log.Fatalf("Failed to dial: %s", err)
	}
	defer client.Close()

	if mode == "run" {
		runCommand(client, os.Args[2])
	} else if mode == "upload" {
		uploadFile(client, os.Args[2], os.Args[3])
	} else if mode == "upload-dir" {
		uploadDir(client, os.Args[2], os.Args[3])
	}
}

func runCommand(client *ssh.Client, cmdStr string) {
	session, err := client.NewSession()
	if err != nil {
		log.Fatalf("Failed to create session: %s", err)
	}
	defer session.Close()

	session.Stdout = os.Stdout
	session.Stderr = os.Stderr
	err = session.Run(cmdStr)
	if err != nil {
		log.Fatalf("Failed to run: %s", err)
	}
}

func uploadDir(client *ssh.Client, localDir, remoteDir string) {
	sftpClient, err := sftp.NewClient(client)
	if err != nil {
		log.Fatalf("Failed to start SFTP: %v", err)
	}
	defer sftpClient.Close()

	filepath.Walk(localDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		relPath, _ := filepath.Rel(localDir, path)
		remotePath := remoteDir + "/" + filepath.ToSlash(relPath)

		if info.IsDir() {
			sftpClient.MkdirAll(remotePath)
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			log.Printf("Skip %s: %v", path, err)
			return nil
		}
		defer f.Close()
		dst, err := sftpClient.Create(remotePath)
		if err != nil {
			log.Printf("Failed to create %s: %v", remotePath, err)
			return nil
		}
		defer dst.Close()
		log.Printf("  %s -> %s (%d bytes)", relPath, remotePath, info.Size())
		io.Copy(dst, f)
		return nil
	})
	log.Println("Directory upload complete.")
}

func uploadFile(client *ssh.Client, localPath, remotePath string) {
	sftp, err := sftp.NewClient(client)
	if err != nil {
		log.Fatalf("Failed to start SFTP: %v", err)
	}
	defer sftp.Close()

	f, err := os.Open(localPath)
	if err != nil {
		log.Fatalf("Failed to open local file: %v", err)
	}
	defer f.Close()

	dstFile, err := sftp.Create(remotePath)
	if err != nil {
		log.Fatalf("Failed to create remote file: %v", err)
	}
	defer dstFile.Close()

	log.Printf("Uploading %s to %s...", localPath, remotePath)
	if _, err := io.Copy(dstFile, f); err != nil {
		log.Fatalf("Failed to upload: %v", err)
	}
	log.Println("Upload successful.")
}
