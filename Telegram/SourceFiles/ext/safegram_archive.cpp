/*
This file is part of SafeGram, a security-focused fork of Telegram Desktop.
Licensed under GNU GPL v3.
*/
#include "ext/safegram_archive.h"

#include "base/openssl_help.h"
#include "base/random.h"
#include "base/unixtime.h"
#include "ext/safegram_settings.h"
#include "settings.h"

#include <QtCore/QDateTime>
#include <QtCore/QDir>
#include <QtCore/QFile>
#include <QtCore/QFileInfo>
#include <QtCore/QJsonArray>
#include <QtCore/QJsonDocument>
#include <QtCore/QJsonObject>
#include <QtCore/QSaveFile>

#include <algorithm>
#include <cstring>
#include <memory>

#ifdef Q_OS_WIN
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <wincrypt.h>
#ifdef _MSC_VER
#pragma comment(lib, "crypt32.lib")
#endif
#endif // Q_OS_WIN

namespace SafeGram {
namespace {

constexpr auto kMagic = "SGA1";
constexpr auto kMagicSize = 4;
constexpr auto kKeySize = 32;
constexpr auto kIvSize = 12;
constexpr auto kTagSize = 16;
constexpr auto kFlushDelayMs = crl::time(2000);
constexpr auto kMaxDeletedRecords = std::size_t(10000);
constexpr auto kMaxEditsPerMessage = std::size_t(50);

struct CipherCtxDeleter {
	void operator()(EVP_CIPHER_CTX *ctx) const {
		if (ctx) {
			EVP_CIPHER_CTX_free(ctx);
		}
	}
};
using CipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, CipherCtxDeleter>;

void SecureClear(QByteArray &buf) {
	if (!buf.isEmpty()) {
		OPENSSL_cleanse(buf.data(), static_cast<size_t>(buf.size()));
		buf.clear();
	}
}

#ifdef Q_OS_WIN
bool ProtectKeyWin(const QByteArray &rawKey, QByteArray &outProtected) {
	DATA_BLOB input{};
	input.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(rawKey.constData()));
	input.cbData = static_cast<DWORD>(rawKey.size());

	DATA_BLOB output{};
	if (!CryptProtectData(
			&input,
			L"SafeGramArchiveKey",
			nullptr,
			nullptr,
			nullptr,
			CRYPTPROTECT_UI_FORBIDDEN,
			&output)) {
		return false;
	}
	outProtected = QByteArray(
		reinterpret_cast<const char*>(output.pbData),
		static_cast<int>(output.cbData));
	OPENSSL_cleanse(output.pbData, output.cbData);
	LocalFree(output.pbData);
	return true;
}

bool UnprotectKeyWin(const QByteArray &protectedKey, QByteArray &outRawKey) {
	DATA_BLOB input{};
	input.pbData = reinterpret_cast<BYTE*>(
		const_cast<char*>(protectedKey.constData()));
	input.cbData = static_cast<DWORD>(protectedKey.size());

	DATA_BLOB output{};
	if (!CryptUnprotectData(
			&input,
			nullptr,
			nullptr,
			nullptr,
			nullptr,
			CRYPTPROTECT_UI_FORBIDDEN,
			&output)) {
		return false;
	}
	outRawKey = QByteArray(
		reinterpret_cast<const char*>(output.pbData),
		static_cast<int>(output.cbData));
	OPENSSL_cleanse(output.pbData, output.cbData);
	LocalFree(output.pbData);
	return (outRawKey.size() == kKeySize);
}
#endif // Q_OS_WIN

} // namespace

ArchiveStore &ArchiveStore::Instance() {
	static ArchiveStore instance;
	return instance;
}

ArchiveStore::ArchiveStore()
: _flushTimer([this] { flushNow(); }) {
}

ArchiveStore::~ArchiveStore() {
	flushNow();
}

QString ArchiveStore::archiveDir() const {
	const auto base = cWorkingDir();
	if (base.isEmpty()) {
		return QString();
	}
	return base + u"tdata/safegram"_q;
}

QString ArchiveStore::archiveFilePath() const {
	const auto dir = archiveDir();
	return dir.isEmpty() ? QString() : (dir + u"/archive.enc"_q);
}

QString ArchiveStore::keyFilePath() const {
	const auto dir = archiveDir();
	return dir.isEmpty() ? QString() : (dir + u"/archive.key"_q);
}

bool ArchiveStore::loadOrCreateMasterKey(QByteArray &outKey) const {
	const auto path = keyFilePath();
	if (path.isEmpty()) {
		return false;
	}
	QFile existing(path);
	if (existing.exists() && existing.open(QIODevice::ReadOnly)) {
		const auto diskBytes = existing.readAll();
#ifdef Q_OS_WIN
		if (UnprotectKeyWin(diskBytes, outKey)) {
			return true;
		}
#else
		if (diskBytes.size() == kKeySize) {
			outKey = diskBytes;
			return true;
		}
#endif
		// Key file corrupted or created under a different OS account: fail closed.
		return false;
	}

	QByteArray freshKey(kKeySize, Qt::Uninitialized);
	base::RandomFill(freshKey.data(), static_cast<size_t>(freshKey.size()));

	QByteArray toStore;
#ifdef Q_OS_WIN
	if (!ProtectKeyWin(freshKey, toStore)) {
		SecureClear(freshKey);
		return false;
	}
#else
	toStore = freshKey;
#endif

	QDir().mkpath(archiveDir());
	QSaveFile outFile(path);
	if (!outFile.open(QIODevice::WriteOnly)) {
		SecureClear(freshKey);
		return false;
	}
	outFile.write(toStore);
	if (!outFile.commit()) {
		SecureClear(freshKey);
		return false;
	}
	QFile::setPermissions(
		path,
		QFileDevice::ReadOwner | QFileDevice::WriteOwner);
	outKey = std::move(freshKey);
	return true;
}

bool ArchiveStore::encryptPayload(
		const QByteArray &plaintext,
		const QByteArray &key,
		QByteArray &outCiphertext) const {
	if (key.size() != kKeySize) {
		return false;
	}
	const auto compressed = qCompress(plaintext, 6);
	unsigned char iv[kIvSize];
	base::RandomFill(iv, kIvSize);

	CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
	if (!ctx) {
		return false;
	}
	if (EVP_EncryptInit_ex(
			ctx.get(),
			EVP_aes_256_gcm(),
			nullptr,
			nullptr,
			nullptr) != 1) {
		return false;
	}
	if (EVP_CIPHER_CTX_ctrl(
			ctx.get(),
			EVP_CTRL_GCM_SET_IVLEN,
			kIvSize,
			nullptr) != 1) {
		return false;
	}
	if (EVP_EncryptInit_ex(
			ctx.get(),
			nullptr,
			nullptr,
			reinterpret_cast<const unsigned char*>(key.constData()),
			iv) != 1) {
		return false;
	}

	QByteArray encrypted(compressed.size() + 16, Qt::Uninitialized);
	int len = 0;
	if (!compressed.isEmpty() && EVP_EncryptUpdate(
			ctx.get(),
			reinterpret_cast<unsigned char*>(encrypted.data()),
			&len,
			reinterpret_cast<const unsigned char*>(compressed.constData()),
			compressed.size()) != 1) {
		return false;
	}
	int finalLen = 0;
	if (EVP_EncryptFinal_ex(
			ctx.get(),
			reinterpret_cast<unsigned char*>(encrypted.data()) + len,
			&finalLen) != 1) {
		return false;
	}
	encrypted.resize(len + finalLen);

	unsigned char tag[kTagSize];
	if (EVP_CIPHER_CTX_ctrl(
			ctx.get(),
			EVP_CTRL_GCM_GET_TAG,
			kTagSize,
			tag) != 1) {
		return false;
	}

	outCiphertext.clear();
	outCiphertext.reserve(kMagicSize + kIvSize + kTagSize + encrypted.size());
	outCiphertext.append(kMagic, kMagicSize);
	outCiphertext.append(reinterpret_cast<const char*>(iv), kIvSize);
	outCiphertext.append(reinterpret_cast<const char*>(tag), kTagSize);
	outCiphertext.append(encrypted);
	return true;
}

bool ArchiveStore::decryptPayload(
		const QByteArray &ciphertext,
		const QByteArray &key,
		QByteArray &outPlaintext) const {
	constexpr auto kHeaderSize = kMagicSize + kIvSize + kTagSize;
	if (key.size() != kKeySize || ciphertext.size() < kHeaderSize) {
		return false;
	}
	if (memcmp(ciphertext.constData(), kMagic, kMagicSize) != 0) {
		return false;
	}
	const auto *iv = reinterpret_cast<const unsigned char*>(
		ciphertext.constData() + kMagicSize);
	const auto *tag = reinterpret_cast<const unsigned char*>(
		ciphertext.constData() + kMagicSize + kIvSize);
	const auto *encData = reinterpret_cast<const unsigned char*>(
		ciphertext.constData() + kHeaderSize);
	const auto encSize = ciphertext.size() - kHeaderSize;

	CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
	if (!ctx) {
		return false;
	}
	if (EVP_DecryptInit_ex(
			ctx.get(),
			EVP_aes_256_gcm(),
			nullptr,
			nullptr,
			nullptr) != 1) {
		return false;
	}
	if (EVP_CIPHER_CTX_ctrl(
			ctx.get(),
			EVP_CTRL_GCM_SET_IVLEN,
			kIvSize,
			nullptr) != 1) {
		return false;
	}
	if (EVP_DecryptInit_ex(
			ctx.get(),
			nullptr,
			nullptr,
			reinterpret_cast<const unsigned char*>(key.constData()),
			iv) != 1) {
		return false;
	}

	QByteArray compressed(encSize + 16, Qt::Uninitialized);
	int len = 0;
	if (encSize > 0 && EVP_DecryptUpdate(
			ctx.get(),
			reinterpret_cast<unsigned char*>(compressed.data()),
			&len,
			encData,
			encSize) != 1) {
		return false;
	}
	if (EVP_CIPHER_CTX_ctrl(
			ctx.get(),
			EVP_CTRL_GCM_SET_TAG,
			kTagSize,
			const_cast<unsigned char*>(tag)) != 1) {
		return false;
	}
	int finalLen = 0;
	if (EVP_DecryptFinal_ex(
			ctx.get(),
			reinterpret_cast<unsigned char*>(compressed.data()) + len,
			&finalLen) != 1) {
		return false;
	}
	compressed.resize(len + finalLen);
	outPlaintext = qUncompress(compressed);
	return !outPlaintext.isEmpty() || compressed.isEmpty();
}

void ArchiveStore::ensureLoaded() const {
	if (_loaded.load(std::memory_order_acquire)) {
		return;
	}
	const_cast<ArchiveStore*>(this)->load();
}

void ArchiveStore::load() {
	{
		std::lock_guard<std::mutex> lock(_mutex);
		const auto path = archiveFilePath();
		if (path.isEmpty()) {
			return;
		}
		_loaded.store(true, std::memory_order_release);

		QFile file(path);
		if (!file.exists() || !file.open(QIODevice::ReadOnly)) {
			return;
		}
		const auto cipher = file.readAll();
		QByteArray key;
		if (!loadOrCreateMasterKey(key)) {
			return;
		}
		QByteArray plain;
		const auto ok = decryptPayload(cipher, key, plain);
		SecureClear(key);
		if (!ok) {
			return;
		}

		auto parseError = QJsonParseError();
		const auto doc = QJsonDocument::fromJson(plain, &parseError);
		SecureClear(plain);
		if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
			return;
		}
		const auto root = doc.object();

		for (const auto &v : root.value(u"deleted"_q).toArray()) {
			const auto o = v.toObject();
			DeletedRecord rec;
			rec.accountId = o.value(u"a"_q).toString().toULongLong();
			rec.peerId = o.value(u"p"_q).toString().toULongLong();
			rec.msgId = o.value(u"m"_q).toString().toLongLong();
			rec.senderId = o.value(u"s"_q).toString().toULongLong();
			rec.senderName = o.value(u"sn"_q).toString();
			rec.peerTitle = o.value(u"pt"_q).toString();
			rec.date = o.value(u"d"_q).toString().toLongLong();
			rec.deletedAt = o.value(u"da"_q).toString().toLongLong();
			rec.text = o.value(u"t"_q).toString();
			_deleted[{ rec.accountId, rec.peerId, rec.msgId }] = std::move(rec);
		}

		for (const auto &v : root.value(u"edits"_q).toArray()) {
			const auto o = v.toObject();
			const MessageKey keyObj{
				o.value(u"a"_q).toString().toULongLong(),
				o.value(u"p"_q).toString().toULongLong(),
				o.value(u"m"_q).toString().toLongLong(),
			};
			std::vector<EditRecord> list;
			for (const auto &ev : o.value(u"h"_q).toArray()) {
				const auto eo = ev.toObject();
				list.push_back({
					.editedAt = eo.value(u"at"_q).toString().toLongLong(),
					.text = eo.value(u"t"_q).toString(),
				});
			}
			if (!list.empty()) {
				_edits[keyObj] = std::move(list);
			}
		}

		for (const auto &v : root.value(u"bookmarks"_q).toArray()) {
			const auto o = v.toObject();
			BookmarkRecord rec;
			rec.accountId = o.value(u"a"_q).toString().toULongLong();
			rec.peerId = o.value(u"p"_q).toString().toULongLong();
			rec.msgId = o.value(u"m"_q).toString().toLongLong();
			rec.date = o.value(u"d"_q).toString().toLongLong();
			rec.createdAt = o.value(u"c"_q).toString().toLongLong();
			rec.peerTitle = o.value(u"pt"_q).toString();
			rec.senderName = o.value(u"sn"_q).toString();
			rec.snippet = o.value(u"s"_q).toString();
			rec.note = o.value(u"n"_q).toString();
			_bookmarks[{ rec.accountId, rec.peerId, rec.msgId }] = std::move(rec);
		}

		for (const auto &v : root.value(u"excluded"_q).toArray()) {
			const auto peerId = v.toString().toULongLong();
			if (peerId != 0) {
				_excludedPeers.insert(peerId);
			}
		}
	}
	pruneExpired(Settings::Instance().archiveRetentionDays());
}

void ArchiveStore::scheduleFlush() {
	crl::on_main([this] {
		_flushTimer.callOnce(kFlushDelayMs);
	});
}

void ArchiveStore::notifyChanged() {
	crl::on_main([this] {
		_changes.fire({});
	});
}

void ArchiveStore::flushNow() {
	QJsonObject root;
	QString path;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (!_dirty) {
			return;
		}
		path = archiveFilePath();
		if (path.isEmpty()) {
			return;
		}

		QJsonArray deletedArr;
		for (const auto &[k, rec] : _deleted) {
			QJsonObject o;
			o.insert(u"a"_q, QString::number(rec.accountId));
			o.insert(u"p"_q, QString::number(rec.peerId));
			o.insert(u"m"_q, QString::number(rec.msgId));
			o.insert(u"s"_q, QString::number(rec.senderId));
			o.insert(u"sn"_q, rec.senderName);
			o.insert(u"pt"_q, rec.peerTitle);
			o.insert(u"d"_q, QString::number(rec.date));
			o.insert(u"da"_q, QString::number(rec.deletedAt));
			o.insert(u"t"_q, rec.text);
			deletedArr.append(o);
		}
		root.insert(u"deleted"_q, deletedArr);

		QJsonArray editsArr;
		for (const auto &[k, list] : _edits) {
			QJsonObject o;
			o.insert(u"a"_q, QString::number(k.accountId));
			o.insert(u"p"_q, QString::number(k.peerId));
			o.insert(u"m"_q, QString::number(k.msgId));
			QJsonArray hArr;
			for (const auto &ed : list) {
				QJsonObject eo;
				eo.insert(u"at"_q, QString::number(ed.editedAt));
				eo.insert(u"t"_q, ed.text);
				hArr.append(eo);
			}
			o.insert(u"h"_q, hArr);
			editsArr.append(o);
		}
		root.insert(u"edits"_q, editsArr);

		QJsonArray bmArr;
		for (const auto &[k, rec] : _bookmarks) {
			QJsonObject o;
			o.insert(u"a"_q, QString::number(rec.accountId));
			o.insert(u"p"_q, QString::number(rec.peerId));
			o.insert(u"m"_q, QString::number(rec.msgId));
			o.insert(u"d"_q, QString::number(rec.date));
			o.insert(u"c"_q, QString::number(rec.createdAt));
			o.insert(u"pt"_q, rec.peerTitle);
			o.insert(u"sn"_q, rec.senderName);
			o.insert(u"s"_q, rec.snippet);
			o.insert(u"n"_q, rec.note);
			bmArr.append(o);
		}
		root.insert(u"bookmarks"_q, bmArr);

		QJsonArray exArr;
		for (const auto peerId : _excludedPeers) {
			exArr.append(QString::number(peerId));
		}
		root.insert(u"excluded"_q, exArr);
		_dirty = false;
	}

	QByteArray key;
	if (!loadOrCreateMasterKey(key)) {
		return;
	}
	auto plain = QJsonDocument(root).toJson(QJsonDocument::Compact);
	QByteArray cipher;
	const auto ok = encryptPayload(plain, key, cipher);
	SecureClear(plain);
	SecureClear(key);
	if (!ok) {
		return;
	}

	QDir().mkpath(archiveDir());
	QSaveFile file(path);
	if (!file.open(QIODevice::WriteOnly)) {
		return;
	}
	file.write(cipher);
	if (file.commit()) {
		QFile::setPermissions(
			path,
			QFileDevice::ReadOwner | QFileDevice::WriteOwner);
	}
}

void ArchiveStore::recordDeleted(DeletedRecord record) {
	ensureLoaded();
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (_excludedPeers.contains(record.peerId)) {
			return;
		}
		const MessageKey key{ record.accountId, record.peerId, record.msgId };
		if (_deleted.size() >= kMaxDeletedRecords && !_deleted.contains(key)) {
			auto oldest = _deleted.begin();
			for (auto it = _deleted.begin(); it != _deleted.end(); ++it) {
				if (it->second.deletedAt < oldest->second.deletedAt) {
					oldest = it;
				}
			}
			if (oldest != _deleted.end()) {
				_deleted.erase(oldest);
			}
		}
		_deleted[key] = std::move(record);
		_dirty = true;
	}
	scheduleFlush();
	notifyChanged();
}

bool ArchiveStore::isDeleted(
		uint64 accountId,
		uint64 peerId,
		int64 msgId) const {
	ensureLoaded();
	std::lock_guard<std::mutex> lock(_mutex);
	return _deleted.contains(MessageKey{ accountId, peerId, msgId });
}

std::vector<DeletedRecord> ArchiveStore::deletedForAccount(
		uint64 accountId,
		uint64 filterPeerId) const {
	ensureLoaded();
	std::vector<DeletedRecord> result;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		for (const auto &[k, rec] : _deleted) {
			if (k.accountId != accountId) {
				continue;
			}
			if (filterPeerId != 0 && k.peerId != filterPeerId) {
				continue;
			}
			result.push_back(rec);
		}
	}
	std::sort(result.begin(), result.end(), [](
			const DeletedRecord &a,
			const DeletedRecord &b) {
		return a.deletedAt > b.deletedAt;
	});
	return result;
}

void ArchiveStore::recordEdit(
		uint64 accountId,
		uint64 peerId,
		int64 msgId,
		int64 editedAt,
		const QString &previousText) {
	ensureLoaded();
	if (previousText.isEmpty()) {
		return;
	}
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (_excludedPeers.contains(peerId)) {
			return;
		}
		auto &list = _edits[MessageKey{ accountId, peerId, msgId }];
		if (!list.empty() && list.back().text == previousText) {
			return;
		}
		if (list.size() >= kMaxEditsPerMessage) {
			list.erase(list.begin());
		}
		list.push_back({ .editedAt = editedAt, .text = previousText });
		_dirty = true;
	}
	scheduleFlush();
	notifyChanged();
}

bool ArchiveStore::hasEdits(
		uint64 accountId,
		uint64 peerId,
		int64 msgId) const {
	ensureLoaded();
	std::lock_guard<std::mutex> lock(_mutex);
	const auto it = _edits.find(MessageKey{ accountId, peerId, msgId });
	return (it != _edits.end() && !it->second.empty());
}

std::vector<EditRecord> ArchiveStore::editsFor(
		uint64 accountId,
		uint64 peerId,
		int64 msgId) const {
	ensureLoaded();
	std::lock_guard<std::mutex> lock(_mutex);
	const auto it = _edits.find(MessageKey{ accountId, peerId, msgId });
	return (it != _edits.end()) ? it->second : std::vector<EditRecord>{};
}

void ArchiveStore::addBookmark(BookmarkRecord record) {
	ensureLoaded();
	{
		std::lock_guard<std::mutex> lock(_mutex);
		const MessageKey key{ record.accountId, record.peerId, record.msgId };
		_bookmarks[key] = std::move(record);
		_dirty = true;
	}
	scheduleFlush();
	notifyChanged();
}

void ArchiveStore::removeBookmark(uint64 accountId, uint64 peerId, int64 msgId) {
	ensureLoaded();
	bool changed = false;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		changed = (_bookmarks.erase(MessageKey{ accountId, peerId, msgId }) > 0);
		if (changed) {
			_dirty = true;
		}
	}
	if (changed) {
		scheduleFlush();
		notifyChanged();
	}
}

bool ArchiveStore::isBookmarked(
		uint64 accountId,
		uint64 peerId,
		int64 msgId) const {
	ensureLoaded();
	std::lock_guard<std::mutex> lock(_mutex);
	return _bookmarks.contains(MessageKey{ accountId, peerId, msgId });
}

std::vector<BookmarkRecord> ArchiveStore::bookmarksForAccount(
		uint64 accountId) const {
	ensureLoaded();
	std::vector<BookmarkRecord> result;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		for (const auto &[k, rec] : _bookmarks) {
			if (k.accountId == accountId) {
				result.push_back(rec);
			}
		}
	}
	std::sort(result.begin(), result.end(), [](
			const BookmarkRecord &a,
			const BookmarkRecord &b) {
		return a.createdAt > b.createdAt;
	});
	return result;
}

bool ArchiveStore::isPeerExcluded(uint64 peerId) const {
	ensureLoaded();
	std::lock_guard<std::mutex> lock(_mutex);
	return _excludedPeers.contains(peerId);
}

void ArchiveStore::togglePeerExcluded(uint64 peerId) {
	ensureLoaded();
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (_excludedPeers.contains(peerId)) {
			_excludedPeers.erase(peerId);
		} else {
			_excludedPeers.insert(peerId);
		}
		_dirty = true;
	}
	scheduleFlush();
	notifyChanged();
}

void ArchiveStore::pruneExpired(int retentionDays) {
	if (retentionDays <= 0) {
		return;
	}
	ensureLoaded();
	const auto now = QDateTime::currentSecsSinceEpoch();
	const auto cutoff = now - static_cast<int64>(retentionDays) * 86400LL;
	bool changed = false;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		for (auto it = _deleted.begin(); it != _deleted.end();) {
			if (it->second.deletedAt > 0 && it->second.deletedAt < cutoff) {
				it = _deleted.erase(it);
				changed = true;
			} else {
				++it;
			}
		}
		for (auto it = _edits.begin(); it != _edits.end();) {
			auto &list = it->second;
			const auto before = list.size();
			list.erase(
				std::remove_if(list.begin(), list.end(), [cutoff](const EditRecord &e) {
					return e.editedAt > 0 && e.editedAt < cutoff;
				}),
				list.end());
			if (list.size() != before) {
				changed = true;
			}
			if (list.empty()) {
				it = _edits.erase(it);
			} else {
				++it;
			}
		}
		if (changed) {
			_dirty = true;
		}
	}
	if (changed) {
		scheduleFlush();
		notifyChanged();
	}
}

void ArchiveStore::wipeAll() {
	ensureLoaded();
	QString path;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		_deleted.clear();
		_edits.clear();
		_bookmarks.clear();
		_dirty = false;
		path = archiveFilePath();
	}
	if (!path.isEmpty()) {
		QFile::remove(path);
	}
	notifyChanged();
}

ArchiveStats ArchiveStore::stats() const {
	ensureLoaded();
	ArchiveStats result;
	QString path;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		result.deletedCount = static_cast<int>(_deleted.size());
		result.editThreads = static_cast<int>(_edits.size());
		for (const auto &[k, list] : _edits) {
			result.editEntries += static_cast<int>(list.size());
		}
		result.bookmarksCount = static_cast<int>(_bookmarks.size());
		result.excludedPeers = static_cast<int>(_excludedPeers.size());
		path = archiveFilePath();
	}
	if (!path.isEmpty()) {
		const QFileInfo fi(path);
		if (fi.exists()) {
			result.diskBytes = fi.size();
		}
	}
	return result;
}

rpl::producer<> ArchiveStore::changes() const {
	return _changes.events();
}

} // namespace SafeGram
