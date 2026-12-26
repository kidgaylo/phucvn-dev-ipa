import AVFoundation
import Foundation

/// Plays bundled background audio automatically while the app is active in the foreground.
@MainActor
final class BackgroundMusicPlayer {
    static let shared = BackgroundMusicPlayer()

    private var player: AVAudioPlayer?
    private var hasConfiguredSession = false

    private init() {}

    func playIfNeeded() {
        configureAudioSessionIfNeeded()
        if let player {
            if !player.isPlaying {
                player.play()
            }
            return
        }

        guard let url = Bundle.main.url(forResource: "pro_nhac", withExtension: "mp3") else {
            log("audio: pro_nhac.mp3 missing from bundle")
            return
        }

        do {
            let audioPlayer = try AVAudioPlayer(contentsOf: url)
            audioPlayer.numberOfLoops = -1
            audioPlayer.volume = 0.7
            audioPlayer.prepareToPlay()
            audioPlayer.play()
            self.player = audioPlayer
            log("audio: started pro_nhac.mp3 loop")
        } catch {
            log("audio: failed to start pro_nhac.mp3: \(error.localizedDescription)")
        }
    }

    func handleScenePhase(_ isActive: Bool) {
        if isActive {
            playIfNeeded()
        } else if let player, player.isPlaying {
            player.pause()
        }
    }

    private func configureAudioSessionIfNeeded() {
        guard !hasConfiguredSession else { return }
        do {
            let session = AVAudioSession.sharedInstance()
            try session.setCategory(.playback, mode: .default, options: [.mixWithOthers])
            try session.setActive(true)
            hasConfiguredSession = true
        } catch {
            log("audio: AVAudioSession error: \(error.localizedDescription)")
        }
    }
}
