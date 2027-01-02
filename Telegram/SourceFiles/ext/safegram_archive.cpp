/*
This file is part of SafeGram, a security-focused fork of Telegram Desktop.
Licensed under GNU GPL v3.
*/
#include "ext/safegram_archive.h"

#include "base/openssl_help.h"
#include "base/random.h"
#include "base/unixtime.h"
#include "core/application.h"
#include "ext/safegram_settings.h"
#include "main/main_domain.h"
#include "mtproto/mtproto_auth_key.h"
#include "settings.h"
#include "storage/storage_domain.h"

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
#include <vector>

#ifdef Q_OS_WIN
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <aclapi.h>
#include <wincrypt.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")
#endif
#endif // Q_OS_WIN

namespace SafeGram {
namespace {

constexpr auto kMagicV1 = "SGA1";
constexpr auto kMagicV2 = "SGA2";
constexpr auto kMagicSize = 4;
constexpr auto kSaltSize = 16;
constexpr auto kKeySize = 32;
constexpr auto kIvSize = 12;
constexpr auto kTagSize = 16;
constexpr auto kKdfContext = "SafeGramArchiveV2";
constexpr auto kKdfContextSize = 17;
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

[[nodiscard]] int64 CurrentEpochSecs() {
	return QDateTime::currentSecsSinceEpoch();
}

[[nodiscard]] bool LocalMuteActive(int64 until, int64 now) {
	return !until || (until > now);
}

[[nodiscard]] QString HashPinPbkdf2(const QString &pin) {
	if (pin.isEmpty()) {
		return QString();
	}
	unsigned char salt[16];
	base::RandomFill(salt, sizeof(salt));
	unsigned char dk[32];
	const auto utf8 = pin.toUtf8();
	const auto ok = PKCS5_PBKDF2_HMAC(
		utf8.constData(),
		utf8.size(),
		salt,
		sizeof(salt),
		200000,
		EVP_sha256(),
		sizeof(dk),
		dk);
	if (ok != 1) {
		return QString();
	}
	const auto out = QString::fromLatin1(
		QByteArray(reinterpret_cast<const char*>(salt), sizeof(salt)).toHex())
		+ ':'
		+ QString::fromLatin1(
			QByteArray(reinterpret_cast<const char*>(dk), sizeof(dk)).toHex());
	OPENSSL_cleanse(dk, sizeof(dk));
	return out;
}

[[nodiscard]] bool VerifyPinPbkdf2(const QString &pin, const QString &stored) {
	const auto parts = stored.split(':');
	if (parts.size() != 2 || pin.isEmpty()) {
		return false;
	}
	const auto salt = QByteArray::fromHex(parts[0].toLatin1());
	const auto expected = QByteArray::fromHex(parts[1].toLatin1());
	if (salt.size() != 16 || expected.size() != 32) {
		return false;
	}
	unsigned char dk[32];
	const auto utf8 = pin.toUtf8();
	const auto ok = PKCS5_PBKDF2_HMAC(
		utf8.constData(),
		utf8.size(),
		reinterpret_cast<const unsigned char*>(salt.constData()),
		salt.size(),
		200000,
		EVP_sha256(),
		sizeof(dk),
		dk);
	const auto match = (ok == 1)
		&& (CRYPTO_memcmp(dk, expected.constData(), sizeof(dk)) == 0);
	OPENSSL_cleanse(dk, sizeof(dk));
	return match;
}

#ifdef Q_OS_WIN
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

void RestrictFileToOwner(const QString &path) {
	if (path.isEmpty()) {
		return;
	}
#ifdef Q_OS_WIN
	HANDLE token = nullptr;
	if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
		return;
	}
	const auto closeToken = gsl::finally([&] {
		CloseHandle(token);
	});

	DWORD needed = 0;
	GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
	if (needed == 0) {
		return;
	}
	std::vector<BYTE> buffer(needed);
	if (!GetTokenInformation(
			token,
			TokenUser,
			buffer.data(),
			needed,
			&needed)) {
		return;
	}
	const auto *user = reinterpret_cast<const TOKEN_USER*>(buffer.data());
	if (!user || !user->User.Sid) {
		return;
	}

	EXPLICIT_ACCESSW ea{};
	ea.grfAccessPermissions = GENERIC_ALL;
	ea.grfAccessMode = SET_ACCESS;
	ea.grfInheritance = NO_INHERITANCE;
	ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
	ea.Trustee.TrusteeType = TRUSTEE_IS_USER;
	ea.Trustee.ptstrName = reinterpret_cast<LPWSTR>(user->User.Sid);

	PACL dacl = nullptr;
	if (SetEntriesInAclW(1, &ea, nullptr, &dacl) != ERROR_SUCCESS || !dacl) {
		return;
	}
	const auto freeDacl = gsl::finally([&] {
		LocalFree(dacl);
	});

	auto nativePath = QDir::toNativeSeparators(path).toStdWString();
	SetNamedSecurityInfoW(
		nativePath.data(),
		SE_FILE_OBJECT,
		DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
		nullptr,
		nullptr,
		dacl,
		nullptr);
#else // Q_OS_WIN
	QFile::setPermissions(
		path,
		QFileDevice::ReadOwner | QFileDevice::WriteOwner);
#endif // Q_OS_WIN
}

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

QString ArchiveStore::legacyKeyFilePath() const {
	const auto dir = archiveDir();
	return dir.isEmpty() ? QString() : (dir + u"/archive.key"_q);
}

bool ArchiveStore::deriveV2Key(
		const unsigned char *salt,
		QByteArray &outKey) const {
	if (!salt || !Core::IsAppLaunched()) {
		return false;
	}
	const auto localKey = Core::App().domain().local().localKey();
	if (!localKey) {
		return false;
	}
	const auto rawLocal = localKey->data();
	if (rawLocal.empty()) {
		return false;
	}

	unsigned char kdfInput[kSaltSize + kKdfContextSize];
	std::memcpy(kdfInput, salt, kSaltSize);
	std::memcpy(kdfInput + kSaltSize, kKdfContext, kKdfContextSize);

	outKey.resize(kKeySize);
	unsigned int outLen = 0;
	const auto ok = (HMAC(
		EVP_sha256(),
		rawLocal.data(),
		static_cast<int>(rawLocal.size()),
		kdfInput,
		sizeof(kdfInput),
		reinterpret_cast<unsigned char*>(outKey.data()),
		&outLen) != nullptr) && (outLen == kKeySize);
	OPENSSL_cleanse(kdfInput, sizeof(kdfInput));
	if (!ok) {
		SecureClear(outKey);
		return false;
	}
	return true;
}

bool ArchiveStore::loadLegacyV1Key(QByteArray &outKey) const {
	const auto path = legacyKeyFilePath();
	if (path.isEmpty()) {
		return false;
	}
	QFile existing(path);
	if (!existing.exists() || !existing.open(QIODevice::ReadOnly)) {
		return false;
	}
	const auto diskBytes = existing.readAll();
#ifdef Q_OS_WIN
	return UnprotectKeyWin(diskBytes, outKey);
#else
	if (diskBytes.size() == kKeySize) {
		outKey = diskBytes;
		return true;
	}
	return false;
#endif
}

void ArchiveStore::removeLegacyKeyFile() const {
	const auto path = legacyKeyFilePath();
	if (path.isEmpty()) {
		return;
	}
	QFile keyFile(path);
	if (!keyFile.exists()) {
		return;
	}
	if (keyFile.open(QIODevice::ReadWrite)) {
		const auto size = keyFile.size();
		if (size > 0 && size <= 65536) {
			QByteArray zeros(static_cast<int>(size), '\0');
			keyFile.seek(0);
			keyFile.write(zeros);
			keyFile.flush();
		}
		keyFile.close();
	}
	QFile::remove(path);
}

bool ArchiveStore::encryptPayloadV2(
		const QByteArray &plaintext,
		QByteArray &outCiphertext) const {
	unsigned char salt[kSaltSize];
	unsigned char iv[kIvSize];
	base::RandomFill(salt, kSaltSize);
	base::RandomFill(iv, kIvSize);

	QByteArray key;
	if (!deriveV2Key(salt, key)) {
		return false;
	}
	auto compressed = qCompress(plaintext, 6);
	const auto clearSecrets = gsl::finally([&] {
		SecureClear(key);
		SecureClear(compressed);
	});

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

	unsigned char aad[kMagicSize + kSaltSize];
	std::memcpy(aad, kMagicV2, kMagicSize);
	std::memcpy(aad + kMagicSize, salt, kSaltSize);
	int aadLen = 0;
	if (EVP_EncryptUpdate(
			ctx.get(),
			nullptr,
			&aadLen,
			aad,
			static_cast<int>(sizeof(aad))) != 1) {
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
	outCiphertext.reserve(
		kMagicSize + kSaltSize + kIvSize + kTagSize + encrypted.size());
	outCiphertext.append(kMagicV2, kMagicSize);
	outCiphertext.append(reinterpret_cast<const char*>(salt), kSaltSize);
	outCiphertext.append(reinterpret_cast<const char*>(iv), kIvSize);
	outCiphertext.append(reinterpret_cast<const char*>(tag), kTagSize);
	outCiphertext.append(encrypted);
	return true;
}

bool ArchiveStore::decryptPayloadV2(
		const QByteArray &ciphertext,
		QByteArray &outPlaintext) const {
	constexpr auto kHeaderSize = kMagicSize + kSaltSize + kIvSize + kTagSize;
	if (ciphertext.size() < kHeaderSize) {
		return false;
	}
	if (std::memcmp(ciphertext.constData(), kMagicV2, kMagicSize) != 0) {
		return false;
	}
	const auto *salt = reinterpret_cast<const unsigned char*>(
		ciphertext.constData() + kMagicSize);
	const auto *iv = reinterpret_cast<const unsigned char*>(
		ciphertext.constData() + kMagicSize + kSaltSize);
	const auto *tag = reinterpret_cast<const unsigned char*>(
		ciphertext.constData() + kMagicSize + kSaltSize + kIvSize);
	const auto *encData = reinterpret_cast<const unsigned char*>(
		ciphertext.constData() + kHeaderSize);
	const auto encSize = ciphertext.size() - kHeaderSize;

	QByteArray key;
	if (!deriveV2Key(salt, key)) {
		return false;
	}
	QByteArray compressed(encSize + 16, Qt::Uninitialized);
	const auto clearSecrets = gsl::finally([&] {
		SecureClear(key);
		SecureClear(compressed);
	});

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

	int aadLen = 0;
	if (EVP_DecryptUpdate(
			ctx.get(),
			nullptr,
			&aadLen,
			reinterpret_cast<const unsigned char*>(ciphertext.constData()),
			kMagicSize + kSaltSize) != 1) {
		return false;
	}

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

bool ArchiveStore::decryptPayloadV1(
		const QByteArray &ciphertext,
		const QByteArray &key,
		QByteArray &outPlaintext) const {
	constexpr auto kHeaderSize = kMagicSize + kIvSize + kTagSize;
	if (key.size() != kKeySize || ciphertext.size() < kHeaderSize) {
		return false;
	}
	if (std::memcmp(ciphertext.constData(), kMagicV1, kMagicSize) != 0) {
		return false;
	}
	const auto *iv = reinterpret_cast<const unsigned char*>(
		ciphertext.constData() + kMagicSize);
	const auto *tag = reinterpret_cast<const unsigned char*>(
		ciphertext.constData() + kMagicSize + kIvSize);
	const auto *encData = reinterpret_cast<const unsigned char*>(
		ciphertext.constData() + kHeaderSize);
	const auto encSize = ciphertext.size() - kHeaderSize;

	QByteArray compressed(encSize + 16, Qt::Uninitialized);
	const auto clearCompressed = gsl::finally([&] {
		SecureClear(compressed);
	});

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

bool ArchiveStore::isPeerExcludedLocked(
		uint64 accountId,
		uint64 peerId) const {
	return _excludedPeers.contains(AccountPeerKey{ accountId, peerId })
		|| _excludedPeers.contains(AccountPeerKey{ 0, peerId });
}

void ArchiveStore::ensureLoaded() const {
	if (_loaded.load(std::memory_order_acquire)) {
		return;
	}
	const_cast<ArchiveStore*>(this)->load();
}

void ArchiveStore::load() {
	auto needsMigrationFlush = false;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (_loaded.load(std::memory_order_acquire)) {
			return;
		}
		const auto path = archiveFilePath();
		if (path.isEmpty() || !Core::IsAppLaunched()) {
			return;
		}
		// Keep archive unloaded while Telegram Local Passcode is still locked.
		if (!Core::App().domain().local().localKey()) {
			return;
		}
		_loaded.store(true, std::memory_order_release);

		QFile file(path);
		if (!file.exists()) {
			return;
		}
		if (!file.open(QIODevice::ReadOnly)) {
			_decryptFailed = true;
			return;
		}
		const auto cipher = file.readAll();
		QByteArray plain;
		auto ok = false;
		if (cipher.size() >= kMagicSize
			&& std::memcmp(cipher.constData(), kMagicV2, kMagicSize) == 0) {
			ok = decryptPayloadV2(cipher, plain);
		} else if (cipher.size() >= kMagicSize
			&& std::memcmp(cipher.constData(), kMagicV1, kMagicSize) == 0) {
			QByteArray legacyKey;
			if (loadLegacyV1Key(legacyKey)) {
				ok = decryptPayloadV1(cipher, legacyKey, plain);
				SecureClear(legacyKey);
			}
			if (ok) {
				_dirty = true;
				_migratedFromLegacy = true;
				needsMigrationFlush = true;
			}
		}
		if (!ok) {
			_decryptFailed = true;
			SecureClear(plain);
			return;
		}

		auto parseError = QJsonParseError();
		const auto doc = QJsonDocument::fromJson(plain, &parseError);
		SecureClear(plain);
		if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
			_decryptFailed = true;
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
			for (const auto &tv : o.value(u"tg"_q).toArray()) {
				const auto tag = tv.toString().trimmed();
				if (!tag.isEmpty()) {
					rec.tags.push_back(tag);
				}
			}
			_bookmarks[{ rec.accountId, rec.peerId, rec.msgId }] = std::move(rec);
		}

		for (const auto &v : root.value(u"excluded"_q).toArray()) {
			if (v.isObject()) {
				const auto o = v.toObject();
				const auto accountId = o.value(u"a"_q).toString().toULongLong();
				const auto peerId = o.value(u"p"_q).toString().toULongLong();
				if (peerId != 0) {
					_excludedPeers.insert(AccountPeerKey{ accountId, peerId });
				}
			} else {
				// Legacy peer-only entry (migrated on next toggle).
				const auto peerId = v.toString().toULongLong();
				if (peerId != 0) {
					_excludedPeers.insert(AccountPeerKey{ 0, peerId });
				}
			}
		}

		const auto now = CurrentEpochSecs();
		for (const auto &v : root.value(u"localMutes"_q).toArray()) {
			const auto entry = v.toObject();
			auto accountOk = false;
			auto peerOk = false;
			const auto accountId = entry.value(u"a"_q).toString()
				.toULongLong(&accountOk);
			const auto peerId = entry.value(u"p"_q).toString()
				.toULongLong(&peerOk);
			const auto topicRootId = int64(entry.value(u"t"_q).toInteger(0));
			const auto until = int64(entry.value(u"u"_q).toInteger(-1));
			if (accountOk
				&& peerOk
				&& peerId
				&& topicRootId >= 0
				&& until >= 0
				&& LocalMuteActive(until, now)) {
				_localMutes.try_emplace(
					LocalMuteKey{ accountId, peerId, topicRootId },
					until);
			}
		}

		for (const auto &v : root.value(u"vaultPeers"_q).toArray()) {
			const auto o = v.toObject();
			const auto a = o.value(u"a"_q).toString().toULongLong();
			const auto p = o.value(u"p"_q).toString().toULongLong();
			if (p != 0) {
				_vaultPeers.insert(AccountPeerKey{ a, p });
			}
		}
		_vaultPinHash = root.value(u"vaultPin"_q).toString();
		_duressPinHash = root.value(u"duressPin"_q).toString();

		_regexFilters.clear();
		for (const auto &v : root.value(u"filters"_q).toArray()) {
			const auto o = v.toObject();
			const auto pat = o.value(u"p"_q).toString();
			if (!pat.isEmpty()) {
				_regexFilters.push_back({
					.pattern = pat,
					.action = std::clamp(o.value(u"act"_q).toInt(0), 0, 2),
					.enabled = o.value(u"en"_q).toBool(true),
				});
			}
		}

		for (const auto &v : root.value(u"aliases"_q).toArray()) {
			const auto o = v.toObject();
			const auto a = o.value(u"a"_q).toString().toULongLong();
			const auto p = o.value(u"p"_q).toString().toULongLong();
			if (p != 0) {
				_aliases[AccountPeerKey{ a, p }] = {
					.alias = o.value(u"al"_q).toString(),
					.note = o.value(u"nt"_q).toString(),
				};
			}
		}

		for (const auto &v : root.value(u"localPins"_q).toArray()) {
			const auto o = v.toObject();
			const auto a = o.value(u"a"_q).toString().toULongLong();
			const auto p = o.value(u"p"_q).toString().toULongLong();
			if (p != 0) {
				_localPins.insert(AccountPeerKey{ a, p });
			}
		}

		const auto secObj = root.value(u"secrets"_q).toObject();
		for (auto it = secObj.begin(); it != secObj.end(); ++it) {
			if (it.value().isString()) {
				_secrets[it.key()] = it.value().toString();
			}
		}
	}
	pruneExpired(Settings::Instance().archiveRetentionDays());
	if (needsMigrationFlush) {
		scheduleFlush();
	}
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
	ensureLoaded();
	if (!_loaded.load(std::memory_order_acquire)) {
		return;
	}
	QJsonObject root;
	QString path;
	auto migratedFromLegacy = false;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (!_dirty || _decryptFailed) {
			return;
		}
		path = archiveFilePath();
		if (path.isEmpty()
			|| !Core::IsAppLaunched()
			|| !Core::App().domain().local().localKey()) {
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
			if (!rec.tags.isEmpty()) {
				QJsonArray tgArr;
				for (const auto &tag : rec.tags) {
					const auto clean = tag.trimmed();
					if (!clean.isEmpty()) {
						tgArr.append(clean);
					}
				}
				if (!tgArr.isEmpty()) {
					o.insert(u"tg"_q, tgArr);
				}
			}
			bmArr.append(o);
		}
		root.insert(u"bookmarks"_q, bmArr);

		QJsonArray exArr;
		for (const auto &key : _excludedPeers) {
			QJsonObject o;
			o.insert(u"a"_q, QString::number(key.accountId));
			o.insert(u"p"_q, QString::number(key.peerId));
			exArr.append(o);
		}
		root.insert(u"excluded"_q, exArr);

		const auto now = CurrentEpochSecs();
		QJsonArray mutesArr;
		for (const auto &[key, until] : _localMutes) {
			if (!LocalMuteActive(until, now)) {
				continue;
			}
			QJsonObject o;
			o.insert(u"a"_q, QString::number(key.accountId));
			o.insert(u"p"_q, QString::number(key.peerId));
			if (key.topicRootId != 0) {
				o.insert(u"t"_q, qint64(key.topicRootId));
			}
			o.insert(u"u"_q, qint64(until));
			mutesArr.append(o);
		}
		root.insert(u"localMutes"_q, mutesArr);

		QJsonArray vaultArr;
		for (const auto &key : _vaultPeers) {
			QJsonObject o;
			o.insert(u"a"_q, QString::number(key.accountId));
			o.insert(u"p"_q, QString::number(key.peerId));
			vaultArr.append(o);
		}
		root.insert(u"vaultPeers"_q, vaultArr);
		if (!_vaultPinHash.isEmpty()) {
			root.insert(u"vaultPin"_q, _vaultPinHash);
		}
		if (!_duressPinHash.isEmpty()) {
			root.insert(u"duressPin"_q, _duressPinHash);
		}

		QJsonArray filtersArr;
		for (const auto &rule : _regexFilters) {
			QJsonObject o;
			o.insert(u"p"_q, rule.pattern);
			o.insert(u"act"_q, rule.action);
			o.insert(u"en"_q, rule.enabled);
			filtersArr.append(o);
		}
		root.insert(u"filters"_q, filtersArr);

		QJsonArray aliasesArr;
		for (const auto &[key, val] : _aliases) {
			if (val.alias.isEmpty() && val.note.isEmpty()) {
				continue;
			}
			QJsonObject o;
			o.insert(u"a"_q, QString::number(key.accountId));
			o.insert(u"p"_q, QString::number(key.peerId));
			o.insert(u"al"_q, val.alias);
			o.insert(u"nt"_q, val.note);
			aliasesArr.append(o);
		}
		root.insert(u"aliases"_q, aliasesArr);

		QJsonArray pinsArr;
		for (const auto &key : _localPins) {
			QJsonObject o;
			o.insert(u"a"_q, QString::number(key.accountId));
			o.insert(u"p"_q, QString::number(key.peerId));
			pinsArr.append(o);
		}
		root.insert(u"localPins"_q, pinsArr);

		QJsonObject secObj;
		for (const auto &[k, v] : _secrets) {
			if (!v.isEmpty()) {
				secObj.insert(k, v);
			}
		}
		root.insert(u"secrets"_q, secObj);

		migratedFromLegacy = _migratedFromLegacy;
		_dirty = false;
	}

	auto plain = QJsonDocument(root).toJson(QJsonDocument::Compact);
	QByteArray cipher;
	const auto ok = encryptPayloadV2(plain, cipher);
	SecureClear(plain);
	if (!ok) {
		std::lock_guard<std::mutex> lock(_mutex);
		_dirty = true;
		return;
	}

	const auto dir = archiveDir();
	QDir().mkpath(dir);
	QSaveFile file(path);
	if (!file.open(QIODevice::WriteOnly)) {
		std::lock_guard<std::mutex> lock(_mutex);
		_dirty = true;
		return;
	}
	file.write(cipher);
	if (!file.commit()) {
		std::lock_guard<std::mutex> lock(_mutex);
		_dirty = true;
		return;
	}
	RestrictFileToOwner(path);
	if (migratedFromLegacy) {
		removeLegacyKeyFile();
		std::lock_guard<std::mutex> lock(_mutex);
		_migratedFromLegacy = false;
	}
}

void ArchiveStore::recordDeleted(DeletedRecord record) {
	ensureLoaded();
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (_decryptFailed
			|| isPeerExcludedLocked(record.accountId, record.peerId)) {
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
		if (_decryptFailed || isPeerExcludedLocked(accountId, peerId)) {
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
		if (_decryptFailed) {
			return;
		}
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

bool ArchiveStore::isPeerExcluded(uint64 accountId, uint64 peerId) const {
	ensureLoaded();
	std::lock_guard<std::mutex> lock(_mutex);
	return isPeerExcludedLocked(accountId, peerId);
}

void ArchiveStore::togglePeerExcluded(uint64 accountId, uint64 peerId) {
	ensureLoaded();
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (_decryptFailed) {
			return;
		}
		const auto scoped = AccountPeerKey{ accountId, peerId };
		const auto legacy = AccountPeerKey{ 0, peerId };
		if (_excludedPeers.contains(scoped) || _excludedPeers.contains(legacy)) {
			_excludedPeers.erase(scoped);
			_excludedPeers.erase(legacy);
		} else {
			_excludedPeers.insert(scoped);
		}
		_dirty = true;
	}
	scheduleFlush();
	notifyChanged();
}

std::optional<int64> ArchiveStore::localMuteUntil(
		uint64 accountId,
		uint64 peerId,
		int64 topicRootId) const {
	ensureLoaded();
	const auto now = CurrentEpochSecs();
	std::lock_guard<std::mutex> lock(_mutex);
	const auto i = _localMutes.find(
		LocalMuteKey{ accountId, peerId, topicRootId });
	if (i == _localMutes.end() || !LocalMuteActive(i->second, now)) {
		return std::nullopt;
	}
	return i->second;
}

void ArchiveStore::setLocalMute(
		uint64 accountId,
		uint64 peerId,
		int64 topicRootId,
		int64 until) {
	ensureLoaded();
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (_decryptFailed) {
			return;
		}
		_localMutes[LocalMuteKey{ accountId, peerId, topicRootId }]
			= std::max(until, int64(0));
		_dirty = true;
	}
	scheduleFlush();
	notifyChanged();
}

void ArchiveStore::clearLocalMute(
		uint64 accountId,
		uint64 peerId,
		int64 topicRootId) {
	ensureLoaded();
	auto removed = false;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		removed = (_localMutes.erase(
			LocalMuteKey{ accountId, peerId, topicRootId }) > 0);
		if (removed) {
			_dirty = true;
		}
	}
	if (removed) {
		scheduleFlush();
		notifyChanged();
	}
}

std::vector<LocalMuteEntry> ArchiveStore::activeLocalMutes(
		uint64 accountId) const {
	ensureLoaded();
	const auto now = CurrentEpochSecs();
	std::vector<LocalMuteEntry> result;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		for (const auto &[key, until] : _localMutes) {
			if (key.accountId == accountId && LocalMuteActive(until, now)) {
				result.push_back({
					.accountId = key.accountId,
					.peerId = key.peerId,
					.topicRootId = key.topicRootId,
					.until = until,
				});
			}
		}
	}
	return result;
}

void ArchiveStore::clearAllLocalMutes(uint64 accountId) {
	ensureLoaded();
	auto removed = false;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		for (auto i = _localMutes.begin(); i != _localMutes.end();) {
			if (i->first.accountId == accountId) {
				i = _localMutes.erase(i);
				removed = true;
			} else {
				++i;
			}
		}
		if (removed) {
			_dirty = true;
		}
	}
	if (removed) {
		scheduleFlush();
		notifyChanged();
	}
}

void ArchiveStore::importLegacyLocalMutes(
		const std::vector<LocalMuteEntry> &entries) {
	if (entries.empty()) {
		return;
	}
	ensureLoaded();
	const auto now = CurrentEpochSecs();
	auto added = false;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (_decryptFailed) {
			return;
		}
		for (const auto &rec : entries) {
			if (rec.peerId && LocalMuteActive(rec.until, now)) {
				const auto key = LocalMuteKey{
					rec.accountId,
					rec.peerId,
					rec.topicRootId,
				};
				if (!_localMutes.contains(key)) {
					_localMutes[key] = rec.until;
					added = true;
				}
			}
		}
		if (added) {
			_dirty = true;
		}
	}
	if (added) {
		scheduleFlush();
		notifyChanged();
	}
}

bool ArchiveStore::isPeerHiddenInVault(uint64 accountId, uint64 peerId) const {
	ensureLoaded();
	std::lock_guard<std::mutex> lock(_mutex);
	return _vaultPeers.contains(AccountPeerKey{ accountId, peerId });
}

void ArchiveStore::togglePeerInVault(uint64 accountId, uint64 peerId) {
	ensureLoaded();
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (_decryptFailed) {
			return;
		}
		const auto key = AccountPeerKey{ accountId, peerId };
		if (_vaultPeers.contains(key)) {
			_vaultPeers.erase(key);
		} else {
			_vaultPeers.insert(key);
		}
		_dirty = true;
	}
	scheduleFlush();
	notifyChanged();
}

std::vector<AccountPeerKey> ArchiveStore::vaultPeers(uint64 accountId) const {
	ensureLoaded();
	std::vector<AccountPeerKey> out;
	std::lock_guard<std::mutex> lock(_mutex);
	for (const auto &k : _vaultPeers) {
		if (k.accountId == accountId) {
			out.push_back(k);
		}
	}
	return out;
}

bool ArchiveStore::isVaultUnlocked() const {
	return _vaultUnlocked.load(std::memory_order_acquire);
}

void ArchiveStore::lockVault() {
	if (_vaultUnlocked.exchange(false, std::memory_order_acq_rel)) {
		notifyChanged();
	}
}

bool ArchiveStore::hasVaultPin() const {
	ensureLoaded();
	std::lock_guard<std::mutex> lock(_mutex);
	return !_vaultPinHash.isEmpty();
}

bool ArchiveStore::setVaultPin(const QString &pin) {
	ensureLoaded();
	const auto hashed = HashPinPbkdf2(pin);
	if (hashed.isEmpty()) {
		return false;
	}
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (_decryptFailed) {
			return false;
		}
		_vaultPinHash = hashed;
		_dirty = true;
	}
	scheduleFlush();
	notifyChanged();
	return true;
}

void ArchiveStore::clearVaultPin() {
	ensureLoaded();
	{
		std::lock_guard<std::mutex> lock(_mutex);
		_vaultPinHash.clear();
		_dirty = true;
	}
	_vaultUnlocked.store(false, std::memory_order_release);
	scheduleFlush();
	notifyChanged();
}

bool ArchiveStore::hasDuressPin() const {
	ensureLoaded();
	std::lock_guard<std::mutex> lock(_mutex);
	return !_duressPinHash.isEmpty();
}

bool ArchiveStore::setDuressPin(const QString &pin) {
	ensureLoaded();
	const auto hashed = HashPinPbkdf2(pin);
	if (hashed.isEmpty()) {
		return false;
	}
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (_decryptFailed) {
			return false;
		}
		_duressPinHash = hashed;
		_dirty = true;
	}
	scheduleFlush();
	notifyChanged();
	return true;
}

void ArchiveStore::clearDuressPin() {
	ensureLoaded();
	{
		std::lock_guard<std::mutex> lock(_mutex);
		_duressPinHash.clear();
		_dirty = true;
	}
	scheduleFlush();
	notifyChanged();
}

ArchiveStore::PinCheckResult ArchiveStore::checkVaultPin(const QString &pin) {
	ensureLoaded();
	QString duressHash;
	QString vaultHash;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		duressHash = _duressPinHash;
		vaultHash = _vaultPinHash;
	}
	if (!duressHash.isEmpty() && VerifyPinPbkdf2(pin, duressHash)) {
		return PinCheckResult::DuressTriggered;
	}
	if (!vaultHash.isEmpty() && VerifyPinPbkdf2(pin, vaultHash)) {
		_vaultUnlocked.store(true, std::memory_order_release);
		notifyChanged();
		return PinCheckResult::Unlocked;
	}
	return PinCheckResult::Invalid;
}

std::vector<RegexFilterRule> ArchiveStore::regexFilters() const {
	ensureLoaded();
	std::lock_guard<std::mutex> lock(_mutex);
	return _regexFilters;
}

void ArchiveStore::setRegexFilters(std::vector<RegexFilterRule> rules) {
	ensureLoaded();
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (_decryptFailed) {
			return;
		}
		_regexFilters = std::move(rules);
		_dirty = true;
	}
	scheduleFlush();
	notifyChanged();
}

QString ArchiveStore::peerAlias(uint64 accountId, uint64 peerId) const {
	ensureLoaded();
	std::lock_guard<std::mutex> lock(_mutex);
	const auto it = _aliases.find(AccountPeerKey{ accountId, peerId });
	return (it != _aliases.end()) ? it->second.alias : QString();
}

QString ArchiveStore::peerNote(uint64 accountId, uint64 peerId) const {
	ensureLoaded();
	std::lock_guard<std::mutex> lock(_mutex);
	const auto it = _aliases.find(AccountPeerKey{ accountId, peerId });
	return (it != _aliases.end()) ? it->second.note : QString();
}

void ArchiveStore::setPeerAliasAndNote(
		uint64 accountId,
		uint64 peerId,
		const QString &alias,
		const QString &note) {
	ensureLoaded();
	const auto a = alias.trimmed().left(64);
	const auto n = note.trimmed().left(500);
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (_decryptFailed) {
			return;
		}
		const auto key = AccountPeerKey{ accountId, peerId };
		if (a.isEmpty() && n.isEmpty()) {
			_aliases.erase(key);
		} else {
			_aliases[key] = { .alias = a, .note = n };
		}
		_dirty = true;
	}
	scheduleFlush();
	notifyChanged();
}

bool ArchiveStore::isLocallyPinned(uint64 accountId, uint64 peerId) const {
	ensureLoaded();
	std::lock_guard<std::mutex> lock(_mutex);
	return _localPins.contains(AccountPeerKey{ accountId, peerId });
}

void ArchiveStore::toggleLocalPin(uint64 accountId, uint64 peerId) {
	ensureLoaded();
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (_decryptFailed) {
			return;
		}
		const auto key = AccountPeerKey{ accountId, peerId };
		if (_localPins.contains(key)) {
			_localPins.erase(key);
		} else {
			_localPins.insert(key);
		}
		_dirty = true;
	}
	scheduleFlush();
	notifyChanged();
}

std::vector<AccountPeerKey> ArchiveStore::localPins(uint64 accountId) const {
	ensureLoaded();
	std::vector<AccountPeerKey> out;
	std::lock_guard<std::mutex> lock(_mutex);
	for (const auto &k : _localPins) {
		if (k.accountId == accountId) {
			out.push_back(k);
		}
	}
	return out;
}

QString ArchiveStore::secretValue(const QString &name) const {
	ensureLoaded();
	std::lock_guard<std::mutex> lock(_mutex);
	const auto it = _secrets.find(name);
	return (it != _secrets.end()) ? it->second : QString();
}

void ArchiveStore::setSecretValue(const QString &name, const QString &value) {
	ensureLoaded();
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (_decryptFailed) {
			return;
		}
		if (value.isEmpty()) {
			_secrets.erase(name);
		} else {
			_secrets[name] = value;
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
	QString path;
	auto hasRemainingMutes = false;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		_deleted.clear();
		_edits.clear();
		_bookmarks.clear();
		_excludedPeers.clear();
		_vaultPeers.clear();
		_vaultPinHash.clear();
		_duressPinHash.clear();
		_regexFilters.clear();
		_aliases.clear();
		_localPins.clear();
		_secrets.clear();
		_vaultUnlocked.store(false, std::memory_order_release);
		_decryptFailed = false;
		_migratedFromLegacy = false;
		hasRemainingMutes = !_localMutes.empty();
		_dirty = hasRemainingMutes;
		path = archiveFilePath();
	}
	removeLegacyKeyFile();
	if (hasRemainingMutes) {
		flushNow();
	} else if (!path.isEmpty()) {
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
		result.decryptFailed = _decryptFailed;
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
