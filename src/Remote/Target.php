<?php
declare(strict_types=1);

namespace Bakkuappu\Remote;

/**
 * An offsite target for copies of the backups (S3-compatible storage or an SFTP/rsync server).
 *
 * Backups are already encrypted, so a target only stores opaque files. Targets are meant to be
 * append-only: Bakkuappu never deletes anything there (retention on the target is the job of
 * the target itself, e.g. bucket lifecycle rules), so credentials without delete permission
 * are enough and recommended.
 */
interface Target
{
    /** Short id used in the state file and in the admin, e.g. "s3" or "sftp". */
    public function id(): string;

    /** Human readable description without secrets, e.g. "S3 my-bucket/vtubes/". */
    public function label(): string;

    /**
     * Uploads $path as $name and checks the result (size; S3 also checks every part).
     * Large uploads resume where a previous attempt stopped.
     *
     * @param callable(string):void $log
     */
    public function upload(string $path, string $name, callable $log): void;

    /**
     * Files on the target (Bakkuappu backups and their .json sidecars).
     *
     * @return array<string,int> name => size
     */
    public function listFiles(): array;

    /** Downloads $name into $dest (a path in the vault). */
    public function download(string $name, string $dest): void;

    /** Small text file (sidecar), e.g. the header summary of a backup. */
    public function putText(string $name, string $content): void;

    public function getText(string $name): string;
}
