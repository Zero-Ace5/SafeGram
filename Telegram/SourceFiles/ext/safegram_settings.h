/*
This file is part of SafeGram, a security-focused fork of Telegram Desktop.
Licensed under GNU GPL v3.
*/
#pragma once

#include <atomic>
#include <compare>
#include <map>
#include <mutex>
#include <optional>
#include <vector>

namespace SafeGram {

struct LocalMuteKey {
	uint64 accountId = 0;
	uint64 peerId = 0;
	int64 topicRootId = 0;

	auto operator<=>(const LocalMuteKey &) const = default;
};

struct LocalMuteEntry {
	uint64 accountId = 0;
	uint64 peerId = 0;
	int64 topicRootId = 0;
	int64 until = 0;
};

class Settings final {
public:
	static Settings &Instance();

	void load();
	void save();

	[[nodiscard]] bool adBlock() const;
	void setAdBlock(bool value);

	[[nodiscard]] bool antiDelete() const;
	void setAntiDelete(bool value);

	[[nodiscard]] bool antiDeleteOwn() const;
	void setAntiDeleteOwn(bool value);

	[[nodiscard]] bool editHistory() const;
	void setEditHistory(bool value);

	[[nodiscard]] int archiveRetentionDays() const;
	void setArchiveRetentionDays(int days);

	[[nodiscard]] bool streamerMode() const;
	void setStreamerMode(bool value);

	[[nodiscard]] bool streamerCaptureBlock() const;
	void setStreamerCaptureBlock(bool value);

	[[nodiscard]] bool streamerHidePreviews() const;
	void setStreamerHidePreviews(bool value);

	[[nodiscard]] bool editHistoryDiffs() const;
	void setEditHistoryDiffs(bool value);

	[[nodiscard]] bool checkSafeGramUpdates() const;
	void setCheckSafeGramUpdates(bool value);

	[[nodiscard]] bool minimalLogging() const;
	void setMinimalLogging(bool value);

	// --- Batch 2 & 3 opt-in settings (all OFF / neutral by default) ---
	[[nodiscard]] bool stripUrlTrackers() const;
	void setStripUrlTrackers(bool value);

	[[nodiscard]] bool phishingLinkWarning() const;
	void setPhishingLinkWarning(bool value);

	[[nodiscard]] bool pasteSecretWarning() const;
	void setPasteSecretWarning(bool value);

	[[nodiscard]] bool stripUploadMetadata() const;
	void setStripUploadMetadata(bool value);

	[[nodiscard]] bool anonymousFilenames() const;
	void setAnonymousFilenames(bool value);

	[[nodiscard]] bool forceRelayCalls() const;
	void setForceRelayCalls(bool value);

	[[nodiscard]] bool confirmBeforeSendMedia() const;
	void setConfirmBeforeSendMedia(bool value);

	[[nodiscard]] bool hiddenChatsVaultEnabled() const;
	void setHiddenChatsVaultEnabled(bool value);

	[[nodiscard]] bool regexFiltersEnabled() const;
	void setRegexFiltersEnabled(bool value);

	[[nodiscard]] bool zalgoFilter() const;
	void setZalgoFilter(bool value);

	[[nodiscard]] bool hideBlockedInGroups() const;
	void setHideBlockedInGroups(bool value);

	[[nodiscard]] bool autoMuteOnJoin() const;
	void setAutoMuteOnJoin(bool value);

	[[nodiscard]] bool adminPowerTools() const;
	void setAdminPowerTools(bool value);

	[[nodiscard]] bool forwardProEnabled() const;
	void setForwardProEnabled(bool value);

	[[nodiscard]] bool deleteForEveryoneDefault() const;
	void setDeleteForEveryoneDefault(bool value);

	[[nodiscard]] bool autoScheduleSlowMode() const;
	void setAutoScheduleSlowMode(bool value);

	[[nodiscard]] bool localChatAliases() const;
	void setLocalChatAliases(bool value);

	[[nodiscard]] bool localPinsEnabled() const;
	void setLocalPinsEnabled(bool value);

	[[nodiscard]] bool developerPowerTools() const;
	void setDeveloperPowerTools(bool value);

	[[nodiscard]] bool sendPhotosUncompressed() const;
	void setSendPhotosUncompressed(bool value);

	[[nodiscard]] bool highQualityPhotos() const;
	void setHighQualityPhotos(bool value);

	[[nodiscard]] bool messageShotEnabled() const;
	void setMessageShotEnabled(bool value);

	[[nodiscard]] bool wideBubbles() const;
	void setWideBubbles(bool value);

	[[nodiscard]] int winBackdropMode() const; // 0=Off, 1=Mica, 2=Acrylic
	void setWinBackdropMode(int mode);

	[[nodiscard]] QString externalVideoPlayer() const;
	void setExternalVideoPlayer(const QString &path);

	[[nodiscard]] bool customTranslatorEnabled() const;
	void setCustomTranslatorEnabled(bool value);

	[[nodiscard]] int translatorProvider() const; // 0=Google,1=Lingva,2=DeepLX,3=OpenAI
	void setTranslatorProvider(int provider);

	[[nodiscard]] QString translatorTargetLang() const;
	void setTranslatorTargetLang(const QString &lang);

	[[nodiscard]] QString translatorEndpoint() const;
	void setTranslatorEndpoint(const QString &url);

	[[nodiscard]] bool byokTranscriptionEnabled() const;
	void setByokTranscriptionEnabled(bool value);

	[[nodiscard]] bool byokSummarizerEnabled() const;
	void setByokSummarizerEnabled(bool value);

	[[nodiscard]] QString byokEndpoint() const;
	void setByokEndpoint(const QString &url);

	[[nodiscard]] QString byokModel() const;
	void setByokModel(const QString &model);

	[[nodiscard]] QString byokWhisperEndpoint() const;
	void setByokWhisperEndpoint(const QString &url);

	[[nodiscard]] QString byokWhisperModel() const;
	void setByokWhisperModel(const QString &model);

	[[nodiscard]] QByteArray exportToJson() const;
	[[nodiscard]] bool importFromJson(const QByteArray &data);

	[[nodiscard]] bool hidePhoneNumber() const;
	void setHidePhoneNumber(bool value);

	[[nodiscard]] bool hideStories() const;
	void setHideStories(bool value);

	[[nodiscard]] bool disableAutoNextChannel() const;
	void setDisableAutoNextChannel(bool value);

	[[nodiscard]] bool confirmBeforeCall() const;
	void setConfirmBeforeCall(bool value);

	[[nodiscard]] bool showSecondsInTime() const;
	void setShowSecondsInTime(bool value);

	[[nodiscard]] bool showPeerMetadata() const;
	void setShowPeerMetadata(bool value);

	[[nodiscard]] bool compactBubbles() const;
	void setCompactBubbles(bool value);

	[[nodiscard]] bool hideClutter() const;
	void setHideClutter(bool value);

	[[nodiscard]] bool recentActionsButton() const;
	void setRecentActionsButton(bool value);

	[[nodiscard]] int maxAccounts() const;
	void setMaxAccounts(int count);

	[[nodiscard]] int deletedOpacity() const;
	void setDeletedOpacity(int percent);

	[[nodiscard]] QString deletedLabel() const;
	void setDeletedLabel(const QString &label);

	[[nodiscard]] bool localMuteEnabled() const;
	void setLocalMuteEnabled(bool value);

	[[nodiscard]] std::optional<int64> localMuteUntil(
		uint64 accountId,
		uint64 peerId,
		int64 topicRootId = 0) const;
	[[nodiscard]] bool isLocallyMuted(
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

	[[nodiscard]] bool muteBots() const;
	void setMuteBots(bool value);

	[[nodiscard]] rpl::producer<> changes() const;
	[[nodiscard]] rpl::producer<bool> adBlockValue() const;
	[[nodiscard]] rpl::producer<bool> streamerModeValue() const;
	[[nodiscard]] rpl::producer<bool> streamerCaptureBlockValue() const;
	[[nodiscard]] rpl::producer<bool> streamerHidePreviewsValue() const;
	[[nodiscard]] rpl::producer<bool> hidePhoneNumberValue() const;
	[[nodiscard]] rpl::producer<bool> hideStoriesValue() const;
	[[nodiscard]] rpl::producer<bool> showPeerMetadataValue() const;

private:
	Settings() = default;

	void ensureLoaded() const;
	void notifyChanged();
	[[nodiscard]] QString filePath() const;

	mutable std::mutex _mutex;
	mutable std::atomic<bool> _loaded = false;

	std::atomic<bool> _adBlock = true;
	std::atomic<bool> _antiDelete = true;
	std::atomic<bool> _antiDeleteOwn = false;
	std::atomic<bool> _editHistory = true;
	std::atomic<int> _archiveRetentionDays = 30;
	std::atomic<bool> _streamerMode = false;
	std::atomic<bool> _hidePhoneNumber = true;
	std::atomic<bool> _hideStories = false;
	std::atomic<bool> _disableAutoNextChannel = true;
	std::atomic<bool> _confirmBeforeCall = true;
	std::atomic<bool> _showSecondsInTime = false;
	std::atomic<bool> _showPeerMetadata = true;
	std::atomic<bool> _compactBubbles = false;
	std::atomic<bool> _hideClutter = false;
	std::atomic<bool> _recentActionsButton = true;
	std::atomic<int> _maxAccounts = 10;
	std::atomic<int> _deletedOpacity = 100;
	std::atomic<bool> _localMuteEnabled = false;
	std::atomic<bool> _muteBots = false;
	std::atomic<bool> _streamerCaptureBlock = false;
	std::atomic<bool> _streamerHidePreviews = false;
	std::atomic<bool> _editHistoryDiffs = false;
	std::atomic<bool> _checkSafeGramUpdates = false;
	std::atomic<bool> _minimalLogging = false;
	std::atomic<bool> _stripUrlTrackers = false;
	std::atomic<bool> _phishingLinkWarning = false;
	std::atomic<bool> _pasteSecretWarning = false;
	std::atomic<bool> _stripUploadMetadata = false;
	std::atomic<bool> _anonymousFilenames = false;
	std::atomic<bool> _forceRelayCalls = false;
	std::atomic<bool> _confirmBeforeSendMedia = false;
	std::atomic<bool> _hiddenChatsVaultEnabled = false;
	std::atomic<bool> _regexFiltersEnabled = false;
	std::atomic<bool> _zalgoFilter = false;
	std::atomic<bool> _hideBlockedInGroups = false;
	std::atomic<bool> _autoMuteOnJoin = false;
	std::atomic<bool> _adminPowerTools = false;
	std::atomic<bool> _forwardProEnabled = false;
	std::atomic<bool> _deleteForEveryoneDefault = false;
	std::atomic<bool> _autoScheduleSlowMode = false;
	std::atomic<bool> _localChatAliases = false;
	std::atomic<bool> _localPinsEnabled = false;
	std::atomic<bool> _developerPowerTools = false;
	std::atomic<bool> _sendPhotosUncompressed = false;
	std::atomic<bool> _highQualityPhotos = false;
	std::atomic<bool> _messageShotEnabled = false;
	std::atomic<bool> _wideBubbles = false;
	std::atomic<int> _winBackdropMode = 0;
	std::atomic<bool> _customTranslatorEnabled = false;
	std::atomic<int> _translatorProvider = 0;
	std::atomic<bool> _byokTranscriptionEnabled = false;
	std::atomic<bool> _byokSummarizerEnabled = false;
	QString _deletedLabel = u"[Deleted]"_q;
	QString _externalVideoPlayer;
	QString _translatorTargetLang = u"en"_q;
	QString _translatorEndpoint;
	QString _byokEndpoint;
	QString _byokModel;
	QString _byokWhisperEndpoint;
	QString _byokWhisperModel = u"whisper-1"_q;

	rpl::event_stream<> _changes;
};

} // namespace SafeGram
