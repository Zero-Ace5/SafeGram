/*
This file is part of SafeGram, a security-focused fork of Telegram Desktop.
Licensed under GNU GPL v3.
*/
#include "ext/safegram_settings.h"

#include "ext/safegram_archive.h"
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

namespace SafeGram {
namespace {

constexpr auto kMinAccounts = 3;
constexpr auto kMaxAccounts = 10;
constexpr auto kMinDeletedOpacity = 25;
constexpr auto kMaxDeletedOpacity = 100;
constexpr auto kMaxDeletedLabelLength = 32;

[[nodiscard]] QString NormalizeDeletedLabel(const QString &label) {
	return label.trimmed().left(kMaxDeletedLabelLength);
}

[[nodiscard]] int64 CurrentEpochSecs() {
	return QDateTime::currentSecsSinceEpoch();
}

[[nodiscard]] bool LocalMuteActive(int64 until, int64 now) {
	return !until || (until > now);
}

[[nodiscard]] int NormalizeRetentionDays(int days) {
	if (days <= 0) {
		return 0;
	}
	if (days <= 7) {
		return 7;
	}
	if (days <= 30) {
		return 30;
	}
	return 90;
}

} // namespace

Settings &Settings::Instance() {
	static Settings instance;
	return instance;
}

QString Settings::filePath() const {
	const auto base = cWorkingDir();
	if (base.isEmpty()) {
		return QString();
	}
	return base + u"tdata/safegram/settings.json"_q;
}

void Settings::ensureLoaded() const {
	if (_loaded.load(std::memory_order_acquire)) {
		return;
	}
	const_cast<Settings*>(this)->load();
}

void Settings::load() {
	std::vector<LocalMuteEntry> legacyMutes;
	auto stripLegacyMutesFromDisk = false;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		const auto path = filePath();
		if (path.isEmpty()) {
			return;
		}
		_loaded.store(true, std::memory_order_release);

		QFile file(path);
		if (!file.exists() || !file.open(QIODevice::ReadOnly)) {
			return;
		}
		auto parseError = QJsonParseError();
		const auto doc = QJsonDocument::fromJson(file.readAll(), &parseError);
		if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
			return;
		}
		const auto obj = doc.object();
		_adBlock.store(obj.value(u"adBlock"_q).toBool(true));
		_antiDelete.store(obj.value(u"antiDelete"_q).toBool(true));
		_antiDeleteOwn.store(obj.value(u"antiDeleteOwn"_q).toBool(false));
		_editHistory.store(obj.value(u"editHistory"_q).toBool(true));
		_archiveRetentionDays.store(NormalizeRetentionDays(
			obj.value(u"archiveRetentionDays"_q).toInt(30)));
		_streamerMode.store(obj.value(u"streamerMode"_q).toBool(false));
		_hidePhoneNumber.store(obj.value(u"hidePhoneNumber"_q).toBool(true));
		_hideStories.store(obj.value(u"hideStories"_q).toBool(false));
		_disableAutoNextChannel.store(
			obj.value(u"disableAutoNextChannel"_q).toBool(true));
		_confirmBeforeCall.store(obj.value(u"confirmBeforeCall"_q).toBool(true));
		_showSecondsInTime.store(obj.value(u"showSecondsInTime"_q).toBool(false));
		_showPeerMetadata.store(obj.value(u"showPeerMetadata"_q).toBool(true));
		_compactBubbles.store(obj.value(u"compactBubbles"_q).toBool(false));
		_hideClutter.store(obj.value(u"hideClutter"_q).toBool(false));
		_recentActionsButton.store(
			obj.value(u"recentActionsButton"_q).toBool(true));
		_maxAccounts.store(std::clamp(
			obj.value(u"maxAccounts"_q).toInt(10),
			kMinAccounts,
			kMaxAccounts));
		_deletedOpacity.store(std::clamp(
			obj.value(u"deletedOpacity"_q).toInt(100),
			kMinDeletedOpacity,
			kMaxDeletedOpacity));
		const auto label = obj.value(u"deletedLabel"_q);
		if (label.isString()) {
			_deletedLabel = NormalizeDeletedLabel(label.toString());
		}
		_localMuteEnabled.store(obj.value(u"localMuteEnabled"_q).toBool(false));
		_muteBots.store(obj.value(u"muteBots"_q).toBool(false));
		_streamerCaptureBlock.store(
			obj.value(u"streamerCaptureBlock"_q).toBool(false));
		_streamerHidePreviews.store(
			obj.value(u"streamerHidePreviews"_q).toBool(false));
		_editHistoryDiffs.store(
			obj.value(u"editHistoryDiffs"_q).toBool(false));
		_checkSafeGramUpdates.store(
			obj.value(u"checkSafeGramUpdates"_q).toBool(false));
		_minimalLogging.store(
			obj.value(u"minimalLogging"_q).toBool(false));
		_stripUrlTrackers.store(obj.value(u"stripUrlTrackers"_q).toBool(false));
		_phishingLinkWarning.store(
			obj.value(u"phishingLinkWarning"_q).toBool(false));
		_pasteSecretWarning.store(
			obj.value(u"pasteSecretWarning"_q).toBool(false));
		_stripUploadMetadata.store(
			obj.value(u"stripUploadMetadata"_q).toBool(false));
		_anonymousFilenames.store(
			obj.value(u"anonymousFilenames"_q).toBool(false));
		_forceRelayCalls.store(obj.value(u"forceRelayCalls"_q).toBool(false));
		_confirmBeforeSendMedia.store(
			obj.value(u"confirmBeforeSendMedia"_q).toBool(false));
		_hiddenChatsVaultEnabled.store(
			obj.value(u"hiddenChatsVaultEnabled"_q).toBool(false));
		_regexFiltersEnabled.store(
			obj.value(u"regexFiltersEnabled"_q).toBool(false));
		_zalgoFilter.store(obj.value(u"zalgoFilter"_q).toBool(false));
		_hideBlockedInGroups.store(
			obj.value(u"hideBlockedInGroups"_q).toBool(false));
		_autoMuteOnJoin.store(obj.value(u"autoMuteOnJoin"_q).toBool(false));
		_adminPowerTools.store(obj.value(u"adminPowerTools"_q).toBool(false));
		_forwardProEnabled.store(
			obj.value(u"forwardProEnabled"_q).toBool(false));
		_deleteForEveryoneDefault.store(
			obj.value(u"deleteForEveryoneDefault"_q).toBool(false));
		_autoScheduleSlowMode.store(
			obj.value(u"autoScheduleSlowMode"_q).toBool(false));
		_localChatAliases.store(obj.value(u"localChatAliases"_q).toBool(false));
		_localPinsEnabled.store(obj.value(u"localPinsEnabled"_q).toBool(false));
		_developerPowerTools.store(
			obj.value(u"developerPowerTools"_q).toBool(false));
		_sendPhotosUncompressed.store(
			obj.value(u"sendPhotosUncompressed"_q).toBool(false));
		_highQualityPhotos.store(
			obj.value(u"highQualityPhotos"_q).toBool(false));
		_messageShotEnabled.store(
			obj.value(u"messageShotEnabled"_q).toBool(false));
		_wideBubbles.store(obj.value(u"wideBubbles"_q).toBool(false));
		_winBackdropMode.store(std::clamp(
			obj.value(u"winBackdropMode"_q).toInt(0),
			0,
			2));
		_externalVideoPlayer = obj.value(u"externalVideoPlayer"_q)
			.toString().trimmed();
		_customTranslatorEnabled.store(
			obj.value(u"customTranslatorEnabled"_q).toBool(false));
		_translatorProvider.store(std::clamp(
			obj.value(u"translatorProvider"_q).toInt(0),
			0,
			3));
		const auto tLang = obj.value(u"translatorTargetLang"_q)
			.toString().trimmed();
		if (!tLang.isEmpty()) {
			_translatorTargetLang = tLang.left(12);
		}
		_translatorEndpoint = obj.value(u"translatorEndpoint"_q)
			.toString().trimmed();
		_byokTranscriptionEnabled.store(
			obj.value(u"byokTranscriptionEnabled"_q).toBool(false));
		_byokSummarizerEnabled.store(
			obj.value(u"byokSummarizerEnabled"_q).toBool(false));
		_byokEndpoint = obj.value(u"byokEndpoint"_q).toString().trimmed();
		_byokModel = obj.value(u"byokModel"_q).toString().trimmed();
		_byokWhisperEndpoint = obj.value(u"byokWhisperEndpoint"_q)
			.toString().trimmed();
		const auto wModel = obj.value(u"byokWhisperModel"_q)
			.toString().trimmed();
		if (!wModel.isEmpty()) {
			_byokWhisperModel = wModel;
		}

		if (obj.contains(u"localMutes"_q)) {
			stripLegacyMutesFromDisk = true;
			const auto now = CurrentEpochSecs();
			for (const auto &value : obj.value(u"localMutes"_q).toArray()) {
				const auto entry = value.toObject();
				auto accountOk = false;
				auto peerOk = false;
				const auto accountId = entry.value(u"account"_q).toString()
					.toULongLong(&accountOk);
				const auto peerId = entry.value(u"peer"_q).toString()
					.toULongLong(&peerOk);
				const auto topicRootId = int64(entry.value(u"topic"_q).toInteger(0));
				const auto until = int64(entry.value(u"until"_q).toInteger(-1));
				if (accountOk
					&& peerOk
					&& peerId
					&& topicRootId >= 0
					&& until >= 0
					&& LocalMuteActive(until, now)) {
					legacyMutes.push_back({
						.accountId = accountId,
						.peerId = peerId,
						.topicRootId = topicRootId,
						.until = until,
					});
				}
			}
		}
	}
	if (!legacyMutes.empty()) {
		ArchiveStore::Instance().importLegacyLocalMutes(legacyMutes);
	}
	if (stripLegacyMutesFromDisk) {
		save();
	}
}

void Settings::save() {
	QJsonObject obj;
	QString path;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		path = filePath();
		if (path.isEmpty()) {
			return;
		}
		obj.insert(u"adBlock"_q, _adBlock.load());
		obj.insert(u"antiDelete"_q, _antiDelete.load());
		obj.insert(u"antiDeleteOwn"_q, _antiDeleteOwn.load());
		obj.insert(u"editHistory"_q, _editHistory.load());
		obj.insert(u"archiveRetentionDays"_q, _archiveRetentionDays.load());
		obj.insert(u"streamerMode"_q, _streamerMode.load());
		obj.insert(u"hidePhoneNumber"_q, _hidePhoneNumber.load());
		obj.insert(u"hideStories"_q, _hideStories.load());
		obj.insert(u"disableAutoNextChannel"_q, _disableAutoNextChannel.load());
		obj.insert(u"confirmBeforeCall"_q, _confirmBeforeCall.load());
		obj.insert(u"showSecondsInTime"_q, _showSecondsInTime.load());
		obj.insert(u"showPeerMetadata"_q, _showPeerMetadata.load());
		obj.insert(u"compactBubbles"_q, _compactBubbles.load());
		obj.insert(u"hideClutter"_q, _hideClutter.load());
		obj.insert(u"recentActionsButton"_q, _recentActionsButton.load());
		obj.insert(u"maxAccounts"_q, _maxAccounts.load());
		obj.insert(u"deletedOpacity"_q, _deletedOpacity.load());
		obj.insert(u"deletedLabel"_q, _deletedLabel);
		obj.insert(u"localMuteEnabled"_q, _localMuteEnabled.load());
		obj.insert(u"muteBots"_q, _muteBots.load());
		obj.insert(u"streamerCaptureBlock"_q, _streamerCaptureBlock.load());
		obj.insert(u"streamerHidePreviews"_q, _streamerHidePreviews.load());
		obj.insert(u"editHistoryDiffs"_q, _editHistoryDiffs.load());
		obj.insert(u"checkSafeGramUpdates"_q, _checkSafeGramUpdates.load());
		obj.insert(u"minimalLogging"_q, _minimalLogging.load());
		obj.insert(u"stripUrlTrackers"_q, _stripUrlTrackers.load());
		obj.insert(u"phishingLinkWarning"_q, _phishingLinkWarning.load());
		obj.insert(u"pasteSecretWarning"_q, _pasteSecretWarning.load());
		obj.insert(u"stripUploadMetadata"_q, _stripUploadMetadata.load());
		obj.insert(u"anonymousFilenames"_q, _anonymousFilenames.load());
		obj.insert(u"forceRelayCalls"_q, _forceRelayCalls.load());
		obj.insert(u"confirmBeforeSendMedia"_q, _confirmBeforeSendMedia.load());
		obj.insert(u"hiddenChatsVaultEnabled"_q, _hiddenChatsVaultEnabled.load());
		obj.insert(u"regexFiltersEnabled"_q, _regexFiltersEnabled.load());
		obj.insert(u"zalgoFilter"_q, _zalgoFilter.load());
		obj.insert(u"hideBlockedInGroups"_q, _hideBlockedInGroups.load());
		obj.insert(u"autoMuteOnJoin"_q, _autoMuteOnJoin.load());
		obj.insert(u"adminPowerTools"_q, _adminPowerTools.load());
		obj.insert(u"forwardProEnabled"_q, _forwardProEnabled.load());
		obj.insert(u"deleteForEveryoneDefault"_q, _deleteForEveryoneDefault.load());
		obj.insert(u"autoScheduleSlowMode"_q, _autoScheduleSlowMode.load());
		obj.insert(u"localChatAliases"_q, _localChatAliases.load());
		obj.insert(u"localPinsEnabled"_q, _localPinsEnabled.load());
		obj.insert(u"developerPowerTools"_q, _developerPowerTools.load());
		obj.insert(u"sendPhotosUncompressed"_q, _sendPhotosUncompressed.load());
		obj.insert(u"highQualityPhotos"_q, _highQualityPhotos.load());
		obj.insert(u"messageShotEnabled"_q, _messageShotEnabled.load());
		obj.insert(u"wideBubbles"_q, _wideBubbles.load());
		obj.insert(u"winBackdropMode"_q, _winBackdropMode.load());
		obj.insert(u"externalVideoPlayer"_q, _externalVideoPlayer);
		obj.insert(u"customTranslatorEnabled"_q, _customTranslatorEnabled.load());
		obj.insert(u"translatorProvider"_q, _translatorProvider.load());
		obj.insert(u"translatorTargetLang"_q, _translatorTargetLang);
		obj.insert(u"translatorEndpoint"_q, _translatorEndpoint);
		obj.insert(u"byokTranscriptionEnabled"_q, _byokTranscriptionEnabled.load());
		obj.insert(u"byokSummarizerEnabled"_q, _byokSummarizerEnabled.load());
		obj.insert(u"byokEndpoint"_q, _byokEndpoint);
		obj.insert(u"byokModel"_q, _byokModel);
		obj.insert(u"byokWhisperEndpoint"_q, _byokWhisperEndpoint);
		obj.insert(u"byokWhisperModel"_q, _byokWhisperModel);
	}

	const auto dir = QFileInfo(path).absolutePath();
	QDir().mkpath(dir);

	QSaveFile file(path);
	if (!file.open(QIODevice::WriteOnly)) {
		return;
	}
	file.write(QJsonDocument(obj).toJson(QJsonDocument::Indented));
	if (file.commit()) {
		RestrictFileToOwner(path);
	}
}

void Settings::notifyChanged() {
	save();
	crl::on_main([this] {
		_changes.fire({});
	});
}

bool Settings::adBlock() const {
	ensureLoaded();
	return _adBlock.load();
}

void Settings::setAdBlock(bool value) {
	ensureLoaded();
	if (_adBlock.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::antiDelete() const {
	ensureLoaded();
	return _antiDelete.load();
}

void Settings::setAntiDelete(bool value) {
	ensureLoaded();
	if (_antiDelete.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::antiDeleteOwn() const {
	ensureLoaded();
	return _antiDeleteOwn.load();
}

void Settings::setAntiDeleteOwn(bool value) {
	ensureLoaded();
	if (_antiDeleteOwn.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::editHistory() const {
	ensureLoaded();
	return _editHistory.load();
}

void Settings::setEditHistory(bool value) {
	ensureLoaded();
	if (_editHistory.exchange(value) != value) {
		notifyChanged();
	}
}

int Settings::archiveRetentionDays() const {
	ensureLoaded();
	return _archiveRetentionDays.load();
}

void Settings::setArchiveRetentionDays(int days) {
	ensureLoaded();
	const auto normalized = NormalizeRetentionDays(days);
	if (_archiveRetentionDays.exchange(normalized) != normalized) {
		notifyChanged();
	}
}

bool Settings::streamerMode() const {
	ensureLoaded();
	return _streamerMode.load();
}

void Settings::setStreamerMode(bool value) {
	ensureLoaded();
	if (_streamerMode.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::streamerCaptureBlock() const {
	ensureLoaded();
	return _streamerCaptureBlock.load();
}

void Settings::setStreamerCaptureBlock(bool value) {
	ensureLoaded();
	if (_streamerCaptureBlock.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::streamerHidePreviews() const {
	ensureLoaded();
	return _streamerHidePreviews.load();
}

void Settings::setStreamerHidePreviews(bool value) {
	ensureLoaded();
	if (_streamerHidePreviews.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::editHistoryDiffs() const {
	ensureLoaded();
	return _editHistoryDiffs.load();
}

void Settings::setEditHistoryDiffs(bool value) {
	ensureLoaded();
	if (_editHistoryDiffs.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::checkSafeGramUpdates() const {
	ensureLoaded();
	return _checkSafeGramUpdates.load();
}

void Settings::setCheckSafeGramUpdates(bool value) {
	ensureLoaded();
	if (_checkSafeGramUpdates.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::minimalLogging() const {
	ensureLoaded();
	return _minimalLogging.load();
}

void Settings::setMinimalLogging(bool value) {
	ensureLoaded();
	if (_minimalLogging.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::stripUrlTrackers() const { ensureLoaded(); return _stripUrlTrackers.load(); }
void Settings::setStripUrlTrackers(bool v) { ensureLoaded(); if (_stripUrlTrackers.exchange(v) != v) notifyChanged(); }
bool Settings::phishingLinkWarning() const { ensureLoaded(); return _phishingLinkWarning.load(); }
void Settings::setPhishingLinkWarning(bool v) { ensureLoaded(); if (_phishingLinkWarning.exchange(v) != v) notifyChanged(); }
bool Settings::pasteSecretWarning() const { ensureLoaded(); return _pasteSecretWarning.load(); }
void Settings::setPasteSecretWarning(bool v) { ensureLoaded(); if (_pasteSecretWarning.exchange(v) != v) notifyChanged(); }
bool Settings::stripUploadMetadata() const { ensureLoaded(); return _stripUploadMetadata.load(); }
void Settings::setStripUploadMetadata(bool v) { ensureLoaded(); if (_stripUploadMetadata.exchange(v) != v) notifyChanged(); }
bool Settings::anonymousFilenames() const { ensureLoaded(); return _anonymousFilenames.load(); }
void Settings::setAnonymousFilenames(bool v) { ensureLoaded(); if (_anonymousFilenames.exchange(v) != v) notifyChanged(); }
bool Settings::forceRelayCalls() const { ensureLoaded(); return _forceRelayCalls.load(); }
void Settings::setForceRelayCalls(bool v) { ensureLoaded(); if (_forceRelayCalls.exchange(v) != v) notifyChanged(); }
bool Settings::confirmBeforeSendMedia() const { ensureLoaded(); return _confirmBeforeSendMedia.load(); }
void Settings::setConfirmBeforeSendMedia(bool v) { ensureLoaded(); if (_confirmBeforeSendMedia.exchange(v) != v) notifyChanged(); }
bool Settings::hiddenChatsVaultEnabled() const { ensureLoaded(); return _hiddenChatsVaultEnabled.load(); }
void Settings::setHiddenChatsVaultEnabled(bool v) { ensureLoaded(); if (_hiddenChatsVaultEnabled.exchange(v) != v) notifyChanged(); }
bool Settings::regexFiltersEnabled() const { ensureLoaded(); return _regexFiltersEnabled.load(); }
void Settings::setRegexFiltersEnabled(bool v) { ensureLoaded(); if (_regexFiltersEnabled.exchange(v) != v) notifyChanged(); }
bool Settings::zalgoFilter() const { ensureLoaded(); return _zalgoFilter.load(); }
void Settings::setZalgoFilter(bool v) { ensureLoaded(); if (_zalgoFilter.exchange(v) != v) notifyChanged(); }
bool Settings::hideBlockedInGroups() const { ensureLoaded(); return _hideBlockedInGroups.load(); }
void Settings::setHideBlockedInGroups(bool v) { ensureLoaded(); if (_hideBlockedInGroups.exchange(v) != v) notifyChanged(); }
bool Settings::autoMuteOnJoin() const { ensureLoaded(); return _autoMuteOnJoin.load(); }
void Settings::setAutoMuteOnJoin(bool v) { ensureLoaded(); if (_autoMuteOnJoin.exchange(v) != v) notifyChanged(); }
bool Settings::adminPowerTools() const { ensureLoaded(); return _adminPowerTools.load(); }
void Settings::setAdminPowerTools(bool v) { ensureLoaded(); if (_adminPowerTools.exchange(v) != v) notifyChanged(); }
bool Settings::forwardProEnabled() const { ensureLoaded(); return _forwardProEnabled.load(); }
void Settings::setForwardProEnabled(bool v) { ensureLoaded(); if (_forwardProEnabled.exchange(v) != v) notifyChanged(); }
bool Settings::deleteForEveryoneDefault() const { ensureLoaded(); return _deleteForEveryoneDefault.load(); }
void Settings::setDeleteForEveryoneDefault(bool v) { ensureLoaded(); if (_deleteForEveryoneDefault.exchange(v) != v) notifyChanged(); }
bool Settings::autoScheduleSlowMode() const { ensureLoaded(); return _autoScheduleSlowMode.load(); }
void Settings::setAutoScheduleSlowMode(bool v) { ensureLoaded(); if (_autoScheduleSlowMode.exchange(v) != v) notifyChanged(); }
bool Settings::localChatAliases() const { ensureLoaded(); return _localChatAliases.load(); }
void Settings::setLocalChatAliases(bool v) { ensureLoaded(); if (_localChatAliases.exchange(v) != v) notifyChanged(); }
bool Settings::localPinsEnabled() const { ensureLoaded(); return _localPinsEnabled.load(); }
void Settings::setLocalPinsEnabled(bool v) { ensureLoaded(); if (_localPinsEnabled.exchange(v) != v) notifyChanged(); }
bool Settings::developerPowerTools() const { ensureLoaded(); return _developerPowerTools.load(); }
void Settings::setDeveloperPowerTools(bool v) { ensureLoaded(); if (_developerPowerTools.exchange(v) != v) notifyChanged(); }
bool Settings::sendPhotosUncompressed() const { ensureLoaded(); return _sendPhotosUncompressed.load(); }
void Settings::setSendPhotosUncompressed(bool v) { ensureLoaded(); if (_sendPhotosUncompressed.exchange(v) != v) notifyChanged(); }
bool Settings::highQualityPhotos() const { ensureLoaded(); return _highQualityPhotos.load(); }
void Settings::setHighQualityPhotos(bool v) { ensureLoaded(); if (_highQualityPhotos.exchange(v) != v) notifyChanged(); }
bool Settings::messageShotEnabled() const { ensureLoaded(); return _messageShotEnabled.load(); }
void Settings::setMessageShotEnabled(bool v) { ensureLoaded(); if (_messageShotEnabled.exchange(v) != v) notifyChanged(); }
bool Settings::wideBubbles() const { ensureLoaded(); return _wideBubbles.load(); }
void Settings::setWideBubbles(bool v) { ensureLoaded(); if (_wideBubbles.exchange(v) != v) notifyChanged(); }
int Settings::winBackdropMode() const { ensureLoaded(); return _winBackdropMode.load(); }
void Settings::setWinBackdropMode(int mode) { ensureLoaded(); const auto c = std::clamp(mode, 0, 2); if (_winBackdropMode.exchange(c) != c) notifyChanged(); }
QString Settings::externalVideoPlayer() const { ensureLoaded(); std::lock_guard<std::mutex> lock(_mutex); return _externalVideoPlayer; }
void Settings::setExternalVideoPlayer(const QString &path) { ensureLoaded(); const auto t = path.trimmed(); { std::lock_guard<std::mutex> lock(_mutex); if (_externalVideoPlayer == t) return; _externalVideoPlayer = t; } notifyChanged(); }
bool Settings::customTranslatorEnabled() const { ensureLoaded(); return _customTranslatorEnabled.load(); }
void Settings::setCustomTranslatorEnabled(bool v) { ensureLoaded(); if (_customTranslatorEnabled.exchange(v) != v) notifyChanged(); }
int Settings::translatorProvider() const { ensureLoaded(); return _translatorProvider.load(); }
void Settings::setTranslatorProvider(int p) { ensureLoaded(); const auto c = std::clamp(p, 0, 3); if (_translatorProvider.exchange(c) != c) notifyChanged(); }
QString Settings::translatorTargetLang() const { ensureLoaded(); std::lock_guard<std::mutex> lock(_mutex); return _translatorTargetLang; }
void Settings::setTranslatorTargetLang(const QString &lang) { ensureLoaded(); const auto t = lang.trimmed().left(12); if (t.isEmpty()) return; { std::lock_guard<std::mutex> lock(_mutex); if (_translatorTargetLang == t) return; _translatorTargetLang = t; } notifyChanged(); }
QString Settings::translatorEndpoint() const { ensureLoaded(); std::lock_guard<std::mutex> lock(_mutex); return _translatorEndpoint; }
void Settings::setTranslatorEndpoint(const QString &url) { ensureLoaded(); const auto t = url.trimmed(); { std::lock_guard<std::mutex> lock(_mutex); if (_translatorEndpoint == t) return; _translatorEndpoint = t; } notifyChanged(); }
bool Settings::byokTranscriptionEnabled() const { ensureLoaded(); return _byokTranscriptionEnabled.load(); }
void Settings::setByokTranscriptionEnabled(bool v) { ensureLoaded(); if (_byokTranscriptionEnabled.exchange(v) != v) notifyChanged(); }
bool Settings::byokSummarizerEnabled() const { ensureLoaded(); return _byokSummarizerEnabled.load(); }
void Settings::setByokSummarizerEnabled(bool v) { ensureLoaded(); if (_byokSummarizerEnabled.exchange(v) != v) notifyChanged(); }
QString Settings::byokEndpoint() const { ensureLoaded(); std::lock_guard<std::mutex> lock(_mutex); return _byokEndpoint; }
void Settings::setByokEndpoint(const QString &url) { ensureLoaded(); const auto t = url.trimmed(); { std::lock_guard<std::mutex> lock(_mutex); if (_byokEndpoint == t) return; _byokEndpoint = t; } notifyChanged(); }
QString Settings::byokModel() const { ensureLoaded(); std::lock_guard<std::mutex> lock(_mutex); return _byokModel; }
void Settings::setByokModel(const QString &m) { ensureLoaded(); const auto t = m.trimmed(); { std::lock_guard<std::mutex> lock(_mutex); if (_byokModel == t) return; _byokModel = t; } notifyChanged(); }
QString Settings::byokWhisperEndpoint() const { ensureLoaded(); std::lock_guard<std::mutex> lock(_mutex); return _byokWhisperEndpoint; }
void Settings::setByokWhisperEndpoint(const QString &url) { ensureLoaded(); const auto t = url.trimmed(); { std::lock_guard<std::mutex> lock(_mutex); if (_byokWhisperEndpoint == t) return; _byokWhisperEndpoint = t; } notifyChanged(); }
QString Settings::byokWhisperModel() const { ensureLoaded(); std::lock_guard<std::mutex> lock(_mutex); return _byokWhisperModel; }
void Settings::setByokWhisperModel(const QString &m) { ensureLoaded(); const auto t = m.trimmed(); if (t.isEmpty()) return; { std::lock_guard<std::mutex> lock(_mutex); if (_byokWhisperModel == t) return; _byokWhisperModel = t; } notifyChanged(); }

QByteArray Settings::exportToJson() const {
	ensureLoaded();
	QJsonObject obj;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		obj.insert(u"schema"_q, u"safegram-settings-v1"_q);
		obj.insert(u"adBlock"_q, _adBlock.load());
		obj.insert(u"antiDelete"_q, _antiDelete.load());
		obj.insert(u"antiDeleteOwn"_q, _antiDeleteOwn.load());
		obj.insert(u"editHistory"_q, _editHistory.load());
		obj.insert(u"editHistoryDiffs"_q, _editHistoryDiffs.load());
		obj.insert(u"archiveRetentionDays"_q, _archiveRetentionDays.load());
		obj.insert(u"streamerMode"_q, _streamerMode.load());
		obj.insert(u"streamerCaptureBlock"_q, _streamerCaptureBlock.load());
		obj.insert(u"streamerHidePreviews"_q, _streamerHidePreviews.load());
		obj.insert(u"hidePhoneNumber"_q, _hidePhoneNumber.load());
		obj.insert(u"hideStories"_q, _hideStories.load());
		obj.insert(u"disableAutoNextChannel"_q, _disableAutoNextChannel.load());
		obj.insert(u"confirmBeforeCall"_q, _confirmBeforeCall.load());
		obj.insert(u"showSecondsInTime"_q, _showSecondsInTime.load());
		obj.insert(u"showPeerMetadata"_q, _showPeerMetadata.load());
		obj.insert(u"compactBubbles"_q, _compactBubbles.load());
		obj.insert(u"hideClutter"_q, _hideClutter.load());
		obj.insert(u"recentActionsButton"_q, _recentActionsButton.load());
		obj.insert(u"maxAccounts"_q, _maxAccounts.load());
		obj.insert(u"deletedOpacity"_q, _deletedOpacity.load());
		obj.insert(u"deletedLabel"_q, _deletedLabel);
		obj.insert(u"localMuteEnabled"_q, _localMuteEnabled.load());
		obj.insert(u"muteBots"_q, _muteBots.load());
		obj.insert(u"checkSafeGramUpdates"_q, _checkSafeGramUpdates.load());
		obj.insert(u"minimalLogging"_q, _minimalLogging.load());
		obj.insert(u"stripUrlTrackers"_q, _stripUrlTrackers.load());
		obj.insert(u"phishingLinkWarning"_q, _phishingLinkWarning.load());
		obj.insert(u"pasteSecretWarning"_q, _pasteSecretWarning.load());
		obj.insert(u"stripUploadMetadata"_q, _stripUploadMetadata.load());
		obj.insert(u"anonymousFilenames"_q, _anonymousFilenames.load());
		obj.insert(u"forceRelayCalls"_q, _forceRelayCalls.load());
		obj.insert(u"confirmBeforeSendMedia"_q, _confirmBeforeSendMedia.load());
		obj.insert(u"hiddenChatsVaultEnabled"_q, _hiddenChatsVaultEnabled.load());
		obj.insert(u"regexFiltersEnabled"_q, _regexFiltersEnabled.load());
		obj.insert(u"zalgoFilter"_q, _zalgoFilter.load());
		obj.insert(u"hideBlockedInGroups"_q, _hideBlockedInGroups.load());
		obj.insert(u"autoMuteOnJoin"_q, _autoMuteOnJoin.load());
		obj.insert(u"adminPowerTools"_q, _adminPowerTools.load());
		obj.insert(u"forwardProEnabled"_q, _forwardProEnabled.load());
		obj.insert(u"deleteForEveryoneDefault"_q, _deleteForEveryoneDefault.load());
		obj.insert(u"autoScheduleSlowMode"_q, _autoScheduleSlowMode.load());
		obj.insert(u"localChatAliases"_q, _localChatAliases.load());
		obj.insert(u"localPinsEnabled"_q, _localPinsEnabled.load());
		obj.insert(u"developerPowerTools"_q, _developerPowerTools.load());
		obj.insert(u"sendPhotosUncompressed"_q, _sendPhotosUncompressed.load());
		obj.insert(u"highQualityPhotos"_q, _highQualityPhotos.load());
		obj.insert(u"messageShotEnabled"_q, _messageShotEnabled.load());
		obj.insert(u"wideBubbles"_q, _wideBubbles.load());
		obj.insert(u"winBackdropMode"_q, _winBackdropMode.load());
		obj.insert(u"externalVideoPlayer"_q, _externalVideoPlayer);
		obj.insert(u"customTranslatorEnabled"_q, _customTranslatorEnabled.load());
		obj.insert(u"translatorProvider"_q, _translatorProvider.load());
		obj.insert(u"translatorTargetLang"_q, _translatorTargetLang);
		obj.insert(u"translatorEndpoint"_q, _translatorEndpoint);
		obj.insert(u"byokTranscriptionEnabled"_q, _byokTranscriptionEnabled.load());
		obj.insert(u"byokSummarizerEnabled"_q, _byokSummarizerEnabled.load());
		obj.insert(u"byokEndpoint"_q, _byokEndpoint);
		obj.insert(u"byokModel"_q, _byokModel);
		obj.insert(u"byokWhisperEndpoint"_q, _byokWhisperEndpoint);
		obj.insert(u"byokWhisperModel"_q, _byokWhisperModel);
	}
	return QJsonDocument(obj).toJson(QJsonDocument::Indented);
}

bool Settings::importFromJson(const QByteArray &data) {
	ensureLoaded();
	auto parseError = QJsonParseError();
	const auto doc = QJsonDocument::fromJson(data, &parseError);
	if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
		return false;
	}
	const auto obj = doc.object();
	{
		std::lock_guard<std::mutex> lock(_mutex);
		const auto readBool = [&](QLatin1String key, std::atomic<bool> &dst) {
			if (obj.contains(key) && obj.value(key).isBool()) {
				dst.store(obj.value(key).toBool());
			}
		};
		readBool(QLatin1String("adBlock"), _adBlock);
		readBool(QLatin1String("antiDelete"), _antiDelete);
		readBool(QLatin1String("antiDeleteOwn"), _antiDeleteOwn);
		readBool(QLatin1String("editHistory"), _editHistory);
		readBool(QLatin1String("editHistoryDiffs"), _editHistoryDiffs);
		readBool(QLatin1String("streamerMode"), _streamerMode);
		readBool(QLatin1String("streamerCaptureBlock"), _streamerCaptureBlock);
		readBool(QLatin1String("streamerHidePreviews"), _streamerHidePreviews);
		readBool(QLatin1String("hidePhoneNumber"), _hidePhoneNumber);
		readBool(QLatin1String("hideStories"), _hideStories);
		readBool(QLatin1String("disableAutoNextChannel"), _disableAutoNextChannel);
		readBool(QLatin1String("confirmBeforeCall"), _confirmBeforeCall);
		readBool(QLatin1String("showSecondsInTime"), _showSecondsInTime);
		readBool(QLatin1String("showPeerMetadata"), _showPeerMetadata);
		readBool(QLatin1String("compactBubbles"), _compactBubbles);
		readBool(QLatin1String("hideClutter"), _hideClutter);
		readBool(QLatin1String("recentActionsButton"), _recentActionsButton);
		readBool(QLatin1String("localMuteEnabled"), _localMuteEnabled);
		readBool(QLatin1String("muteBots"), _muteBots);
		readBool(QLatin1String("checkSafeGramUpdates"), _checkSafeGramUpdates);
		readBool(QLatin1String("minimalLogging"), _minimalLogging);
		readBool(QLatin1String("stripUrlTrackers"), _stripUrlTrackers);
		readBool(QLatin1String("phishingLinkWarning"), _phishingLinkWarning);
		readBool(QLatin1String("pasteSecretWarning"), _pasteSecretWarning);
		readBool(QLatin1String("stripUploadMetadata"), _stripUploadMetadata);
		readBool(QLatin1String("anonymousFilenames"), _anonymousFilenames);
		readBool(QLatin1String("forceRelayCalls"), _forceRelayCalls);
		readBool(QLatin1String("confirmBeforeSendMedia"), _confirmBeforeSendMedia);
		readBool(QLatin1String("hiddenChatsVaultEnabled"), _hiddenChatsVaultEnabled);
		readBool(QLatin1String("regexFiltersEnabled"), _regexFiltersEnabled);
		readBool(QLatin1String("zalgoFilter"), _zalgoFilter);
		readBool(QLatin1String("hideBlockedInGroups"), _hideBlockedInGroups);
		readBool(QLatin1String("autoMuteOnJoin"), _autoMuteOnJoin);
		readBool(QLatin1String("adminPowerTools"), _adminPowerTools);
		readBool(QLatin1String("forwardProEnabled"), _forwardProEnabled);
		readBool(QLatin1String("deleteForEveryoneDefault"), _deleteForEveryoneDefault);
		readBool(QLatin1String("autoScheduleSlowMode"), _autoScheduleSlowMode);
		readBool(QLatin1String("localChatAliases"), _localChatAliases);
		readBool(QLatin1String("localPinsEnabled"), _localPinsEnabled);
		readBool(QLatin1String("developerPowerTools"), _developerPowerTools);
		readBool(QLatin1String("sendPhotosUncompressed"), _sendPhotosUncompressed);
		readBool(QLatin1String("highQualityPhotos"), _highQualityPhotos);
		readBool(QLatin1String("messageShotEnabled"), _messageShotEnabled);
		readBool(QLatin1String("wideBubbles"), _wideBubbles);
		readBool(QLatin1String("customTranslatorEnabled"), _customTranslatorEnabled);
		readBool(QLatin1String("byokTranscriptionEnabled"), _byokTranscriptionEnabled);
		readBool(QLatin1String("byokSummarizerEnabled"), _byokSummarizerEnabled);
		if (obj.value(u"winBackdropMode"_q).isDouble()) {
			_winBackdropMode.store(std::clamp(
				obj.value(u"winBackdropMode"_q).toInt(), 0, 2));
		}
		if (obj.value(u"translatorProvider"_q).isDouble()) {
			_translatorProvider.store(std::clamp(
				obj.value(u"translatorProvider"_q).toInt(), 0, 3));
		}
		if (obj.value(u"externalVideoPlayer"_q).isString()) {
			_externalVideoPlayer = obj.value(u"externalVideoPlayer"_q).toString().trimmed();
		}
		if (obj.value(u"translatorTargetLang"_q).isString()) {
			const auto t = obj.value(u"translatorTargetLang"_q).toString().trimmed().left(12);
			if (!t.isEmpty()) _translatorTargetLang = t;
		}
		if (obj.value(u"translatorEndpoint"_q).isString()) {
			_translatorEndpoint = obj.value(u"translatorEndpoint"_q).toString().trimmed();
		}
		if (obj.value(u"byokEndpoint"_q).isString()) {
			_byokEndpoint = obj.value(u"byokEndpoint"_q).toString().trimmed();
		}
		if (obj.value(u"byokModel"_q).isString()) {
			_byokModel = obj.value(u"byokModel"_q).toString().trimmed();
		}
		if (obj.value(u"byokWhisperEndpoint"_q).isString()) {
			_byokWhisperEndpoint = obj.value(u"byokWhisperEndpoint"_q).toString().trimmed();
		}
		if (obj.value(u"byokWhisperModel"_q).isString()) {
			const auto t = obj.value(u"byokWhisperModel"_q).toString().trimmed();
			if (!t.isEmpty()) _byokWhisperModel = t;
		}

		if (obj.value(u"archiveRetentionDays"_q).isDouble()) {
			_archiveRetentionDays.store(NormalizeRetentionDays(
				obj.value(u"archiveRetentionDays"_q).toInt()));
		}
		if (obj.value(u"maxAccounts"_q).isDouble()) {
			_maxAccounts.store(std::clamp(
				obj.value(u"maxAccounts"_q).toInt(),
				kMinAccounts,
				kMaxAccounts));
		}
		if (obj.value(u"deletedOpacity"_q).isDouble()) {
			_deletedOpacity.store(std::clamp(
				obj.value(u"deletedOpacity"_q).toInt(),
				kMinDeletedOpacity,
				kMaxDeletedOpacity));
		}
		if (obj.value(u"deletedLabel"_q).isString()) {
			_deletedLabel = NormalizeDeletedLabel(
				obj.value(u"deletedLabel"_q).toString());
		}
	}
	notifyChanged();
	return true;
}

bool Settings::hidePhoneNumber() const {
	ensureLoaded();
	return _hidePhoneNumber.load();
}

void Settings::setHidePhoneNumber(bool value) {
	ensureLoaded();
	if (_hidePhoneNumber.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::hideStories() const {
	ensureLoaded();
	return _hideStories.load();
}

void Settings::setHideStories(bool value) {
	ensureLoaded();
	if (_hideStories.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::disableAutoNextChannel() const {
	ensureLoaded();
	return _disableAutoNextChannel.load();
}

void Settings::setDisableAutoNextChannel(bool value) {
	ensureLoaded();
	if (_disableAutoNextChannel.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::confirmBeforeCall() const {
	ensureLoaded();
	return _confirmBeforeCall.load();
}

void Settings::setConfirmBeforeCall(bool value) {
	ensureLoaded();
	if (_confirmBeforeCall.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::showSecondsInTime() const {
	ensureLoaded();
	return _showSecondsInTime.load();
}

void Settings::setShowSecondsInTime(bool value) {
	ensureLoaded();
	if (_showSecondsInTime.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::showPeerMetadata() const {
	ensureLoaded();
	return _showPeerMetadata.load();
}

void Settings::setShowPeerMetadata(bool value) {
	ensureLoaded();
	if (_showPeerMetadata.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::compactBubbles() const {
	ensureLoaded();
	return _compactBubbles.load();
}

void Settings::setCompactBubbles(bool value) {
	ensureLoaded();
	if (_compactBubbles.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::hideClutter() const {
	ensureLoaded();
	return _hideClutter.load();
}

void Settings::setHideClutter(bool value) {
	ensureLoaded();
	if (_hideClutter.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::recentActionsButton() const {
	ensureLoaded();
	return _recentActionsButton.load();
}

void Settings::setRecentActionsButton(bool value) {
	ensureLoaded();
	if (_recentActionsButton.exchange(value) != value) {
		notifyChanged();
	}
}

int Settings::maxAccounts() const {
	ensureLoaded();
	return _maxAccounts.load();
}

void Settings::setMaxAccounts(int count) {
	ensureLoaded();
	const auto clamped = std::clamp(count, kMinAccounts, kMaxAccounts);
	if (_maxAccounts.exchange(clamped) != clamped) {
		notifyChanged();
	}
}

int Settings::deletedOpacity() const {
	ensureLoaded();
	return _deletedOpacity.load();
}

void Settings::setDeletedOpacity(int percent) {
	ensureLoaded();
	const auto clamped = std::clamp(
		percent,
		kMinDeletedOpacity,
		kMaxDeletedOpacity);
	if (_deletedOpacity.exchange(clamped) != clamped) {
		notifyChanged();
	}
}

QString Settings::deletedLabel() const {
	ensureLoaded();
	std::lock_guard<std::mutex> lock(_mutex);
	return _deletedLabel;
}

void Settings::setDeletedLabel(const QString &label) {
	ensureLoaded();
	const auto normalized = NormalizeDeletedLabel(label);
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (_deletedLabel == normalized) {
			return;
		}
		_deletedLabel = normalized;
	}
	notifyChanged();
}

bool Settings::localMuteEnabled() const {
	ensureLoaded();
	return _localMuteEnabled.load();
}

void Settings::setLocalMuteEnabled(bool value) {
	ensureLoaded();
	if (_localMuteEnabled.exchange(value) != value) {
		notifyChanged();
	}
}

std::optional<int64> Settings::localMuteUntil(
		uint64 accountId,
		uint64 peerId,
		int64 topicRootId) const {
	ensureLoaded();
	return ArchiveStore::Instance().localMuteUntil(
		accountId,
		peerId,
		topicRootId);
}

bool Settings::isLocallyMuted(
		uint64 accountId,
		uint64 peerId,
		int64 topicRootId) const {
	if (!localMuteEnabled()) {
		return false;
	}
	if (localMuteUntil(accountId, peerId, topicRootId).has_value()) {
		return true;
	}
	return (topicRootId != 0)
		&& localMuteUntil(accountId, peerId, 0).has_value();
}

void Settings::setLocalMute(
		uint64 accountId,
		uint64 peerId,
		int64 topicRootId,
		int64 until) {
	ensureLoaded();
	ArchiveStore::Instance().setLocalMute(accountId, peerId, topicRootId, until);
}

void Settings::clearLocalMute(
		uint64 accountId,
		uint64 peerId,
		int64 topicRootId) {
	ensureLoaded();
	ArchiveStore::Instance().clearLocalMute(accountId, peerId, topicRootId);
}

std::vector<LocalMuteEntry> Settings::activeLocalMutes(
		uint64 accountId) const {
	ensureLoaded();
	return ArchiveStore::Instance().activeLocalMutes(accountId);
}

void Settings::clearAllLocalMutes(uint64 accountId) {
	ensureLoaded();
	ArchiveStore::Instance().clearAllLocalMutes(accountId);
}

bool Settings::muteBots() const {
	ensureLoaded();
	return _muteBots.load();
}

void Settings::setMuteBots(bool value) {
	ensureLoaded();
	if (_muteBots.exchange(value) != value) {
		notifyChanged();
	}
}

rpl::producer<> Settings::changes() const {
	return _changes.events();
}

rpl::producer<bool> Settings::adBlockValue() const {
	return rpl::single(rpl::empty) | rpl::then(_changes.events())
		| rpl::map([this] { return adBlock(); })
		| rpl::distinct_until_changed();
}

rpl::producer<bool> Settings::streamerModeValue() const {
	return rpl::single(rpl::empty) | rpl::then(_changes.events())
		| rpl::map([this] { return streamerMode(); })
		| rpl::distinct_until_changed();
}

rpl::producer<bool> Settings::streamerCaptureBlockValue() const {
	return rpl::single(rpl::empty) | rpl::then(_changes.events())
		| rpl::map([this] { return streamerCaptureBlock(); })
		| rpl::distinct_until_changed();
}

rpl::producer<bool> Settings::streamerHidePreviewsValue() const {
	return rpl::single(rpl::empty) | rpl::then(_changes.events())
		| rpl::map([this] { return streamerHidePreviews(); })
		| rpl::distinct_until_changed();
}

rpl::producer<bool> Settings::hidePhoneNumberValue() const {
	return rpl::single(rpl::empty) | rpl::then(_changes.events())
		| rpl::map([this] { return hidePhoneNumber(); })
		| rpl::distinct_until_changed();
}

rpl::producer<bool> Settings::hideStoriesValue() const {
	return rpl::single(rpl::empty) | rpl::then(_changes.events())
		| rpl::map([this] { return hideStories(); })
		| rpl::distinct_until_changed();
}

rpl::producer<bool> Settings::showPeerMetadataValue() const {
	return rpl::single(rpl::empty) | rpl::then(_changes.events())
		| rpl::map([this] { return showPeerMetadata(); })
		| rpl::distinct_until_changed();
}

} // namespace SafeGram
