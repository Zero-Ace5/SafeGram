/*
This file is part of SafeGram, a security-focused fork of Telegram Desktop.
Licensed under GNU GPL v3.
*/
#pragma once

#include "base/timer.h"

#include <atomic>
#include <compare>
#include <cstdint>
#include <map>
#include <mutex>
#include <set>
#include <tuple>
#include <vector>

namespace SafeGram {

struct MessageKey {
	uint64 accountId = 0;
	uint64 peerId = 0;
	int64 msgId = 0;

	auto operator<=>(const MessageKey &) const = default;
};

struct DeletedRecord {
	uint64 accountId = 0;
	uint64 peerId = 0;
	int64 msgId = 0;
	uint64 senderId = 0;
	QString senderName;
	QString peerTitle;
	int64 date = 0;
	int64 deletedAt = 0;
	QString text;
};

struct EditRecord {
	int64 editedAt = 0;
	QString text;
};

struct BookmarkRecord {
	uint64 accountId = 0;
	uint64 peerId = 0;
	int64 msgId = 0;
	int64 date = 0;
	int64 createdAt = 0;
	QString peerTitle;
	QString senderName;
	QString snippet;
	QString note;
};

struct ArchiveStats {
	int deletedCount = 0;
	int editThreads = 0;
	int editEntries = 0;
	int bookmarksCount = 0;
	int excludedPeers = 0;
	qint64 diskBytes = 0;
	bool encryptedOnDisk = true;
};

class ArchiveStore final {
public:
	static ArchiveStore &Instance();

	void load();
	void flushNow();

	void recordDeleted(DeletedRecord record);
	[[nodiscard]] bool isDeleted(
		uint64 accountId,
		uint64 peerId,
		int64 msgId) const;
	[[nodiscard]] std::vector<DeletedRecord> deletedForAccount(
		uint64 accountId,
		uint64 filterPeerId = 0) const;

	void recordEdit(
		uint64 accountId,
		uint64 peerId,
		int64 msgId,
		int64 editedAt,
		const QString &previousText);
	[[nodiscard]] bool hasEdits(
		uint64 accountId,
		uint64 peerId,
		int64 msgId) const;
	[[nodiscard]] std::vector<EditRecord> editsFor(
		uint64 accountId,
		uint64 peerId,
		int64 msgId) const;

	void addBookmark(BookmarkRecord record);
	void removeBookmark(uint64 accountId, uint64 peerId, int64 msgId);
	[[nodiscard]] bool isBookmarked(
		uint64 accountId,
		uint64 peerId,
		int64 msgId) const;
	[[nodiscard]] std::vector<BookmarkRecord> bookmarksForAccount(
		uint64 accountId) const;

	[[nodiscard]] bool isPeerExcluded(uint64 peerId) const;
	void togglePeerExcluded(uint64 peerId);

	void pruneExpired(int retentionDays);
	void wipeAll();

	[[nodiscard]] ArchiveStats stats() const;
	[[nodiscard]] rpl::producer<> changes() const;

private:
	ArchiveStore();
	~ArchiveStore();

	void ensureLoaded() const;
	void scheduleFlush();
	void notifyChanged();

	[[nodiscard]] QString archiveDir() const;
	[[nodiscard]] QString archiveFilePath() const;
	[[nodiscard]] QString keyFilePath() const;

	[[nodiscard]] bool loadOrCreateMasterKey(QByteArray &outKey) const;
	[[nodiscard]] bool encryptPayload(
		const QByteArray &plaintext,
		const QByteArray &key,
		QByteArray &outCiphertext) const;
	[[nodiscard]] bool decryptPayload(
		const QByteArray &ciphertext,
		const QByteArray &key,
		QByteArray &outPlaintext) const;

	mutable std::mutex _mutex;
	mutable std::atomic<bool> _loaded = false;
	bool _dirty = false;

	std::map<MessageKey, DeletedRecord> _deleted;
	std::map<MessageKey, std::vector<EditRecord>> _edits;
	std::map<MessageKey, BookmarkRecord> _bookmarks;
	std::set<uint64> _excludedPeers;

	base::Timer _flushTimer;
	rpl::event_stream<> _changes;
};

} // namespace SafeGram
