/*
This file is part of SafeGram, a security-focused fork of Telegram Desktop.
Licensed under GNU GPL v3.
*/
#pragma once

#include "base/timer.h"
#include "ext/safegram_settings.h"

#include <atomic>
#include <compare>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <tuple>
#include <vector>

namespace SafeGram {

void RestrictFileToOwner(const QString &path);

struct AccountPeerKey {
	uint64 accountId = 0;
	uint64 peerId = 0;

	auto operator<=>(const AccountPeerKey &) const = default;
};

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
	QStringList tags;
};

struct ArchiveStats {
	int deletedCount = 0;
	int editThreads = 0;
	int editEntries = 0;
	int bookmarksCount = 0;
	int excludedPeers = 0;
	qint64 diskBytes = 0;
	bool encryptedOnDisk = true;
	bool decryptFailed = false;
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

	[[nodiscard]] bool isPeerExcluded(uint64 accountId, uint64 peerId) const;
	void togglePeerExcluded(uint64 accountId, uint64 peerId);

	[[nodiscard]] std::optional<int64> localMuteUntil(
		uint64 accountId,
		uint64 peerId,
		int64 topicRootId = 0) const;
	void setLocalMute(
		uint64 accountId,
		uint64 peerId,
		int64 topicRootId,
		int64 until);
	void clearLocalMute(
		uint64 accountId,
		uint64 peerId,
		int64 topicRootId = 0);
	[[nodiscard]] std::vector<LocalMuteEntry> activeLocalMutes(
		uint64 accountId) const;
	void clearAllLocalMutes(uint64 accountId);
	void importLegacyLocalMutes(const std::vector<LocalMuteEntry> &entries);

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
	[[nodiscard]] bool isPeerExcludedLocked(
		uint64 accountId,
		uint64 peerId) const;

	[[nodiscard]] QString archiveDir() const;
	[[nodiscard]] QString archiveFilePath() const;
	[[nodiscard]] QString legacyKeyFilePath() const;

	[[nodiscard]] bool deriveV2Key(
		const unsigned char *salt,
		QByteArray &outKey) const;
	[[nodiscard]] bool loadLegacyV1Key(QByteArray &outKey) const;
	void removeLegacyKeyFile() const;

	[[nodiscard]] bool encryptPayloadV2(
		const QByteArray &plaintext,
		QByteArray &outCiphertext) const;
	[[nodiscard]] bool decryptPayloadV2(
		const QByteArray &ciphertext,
		QByteArray &outPlaintext) const;
	[[nodiscard]] bool decryptPayloadV1(
		const QByteArray &ciphertext,
		const QByteArray &key,
		QByteArray &outPlaintext) const;

	mutable std::mutex _mutex;
	mutable std::atomic<bool> _loaded = false;
	bool _dirty = false;
	bool _decryptFailed = false;
	bool _migratedFromLegacy = false;

	std::map<MessageKey, DeletedRecord> _deleted;
	std::map<MessageKey, std::vector<EditRecord>> _edits;
	std::map<MessageKey, BookmarkRecord> _bookmarks;
	std::set<AccountPeerKey> _excludedPeers;
	std::map<LocalMuteKey, int64> _localMutes;

	base::Timer _flushTimer;
	rpl::event_stream<> _changes;
};

} // namespace SafeGram
