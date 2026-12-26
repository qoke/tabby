import { marker as _ } from '@biesbjerg/ngx-translate-extract-marker'
import { AfterViewChecked, Component, ElementRef, EventEmitter, HostListener, Input, OnChanges, OnDestroy, OnInit, Output, ViewChild } from '@angular/core'
import { Subscription } from 'rxjs'
import { NotificationsService, TranslateService } from 'tabby-core'
import type { PinEntryResult, SecurityKeyPrompt, SecurityKeyPromptState } from '../securityKey/prompt'

const TYPED_AHEAD_MS = 500

// The panel comes and goes with the states of a prompt, so the prompts that had their notice are kept here
const noticed = new WeakSet<SecurityKeyPrompt>()

/** @hidden */
@Component({
    selector: 'security-key-prompt-panel',
    templateUrl: './securityKeyPromptPanel.component.pug',
    styleUrls: ['./keyboardInteractiveAuthPanel.component.scss'],
})
export class SecurityKeyPromptPanelComponent implements OnInit, OnChanges, AfterViewChecked, OnDestroy {
    @Input() prompt: SecurityKeyPrompt
    @Input() tabHasFocus = true
    @Output() done = new EventEmitter<void>()
    /** The PIN field or Try again */
    @ViewChild('control') control?: ElementRef<HTMLElement>
    pin = ''
    /** Why the last entry was not sent */
    refusal: PinEntryResult|'typed-ahead'|null = null
    secondsLeft = 0
    private typedAhead = false
    private focused: HTMLElement|null = null
    private focusedAt = 0
    private followed: SecurityKeyPrompt|null = null
    private states: Subscription|null = null
    private countdown: ReturnType<typeof setInterval>|null = null

    constructor (
        private notifications: NotificationsService,
        private translate: TranslateService,
    ) { }

    ngOnInit (): void {
        this.follow()
        this.countdown = setInterval(() => this.updateCountdown(), 1000)
    }

    ngOnChanges (): void {
        // The tab can hand over its next prompt while this panel stays on screen
        if (this.followed && this.followed !== this.prompt) {
            this.follow()
        }
    }

    ngAfterViewChecked (): void {
        // Keys typed for another tab or for a dialog in front must not land in the PIN field
        const mayTakeKeyboard = this.tabHasFocus && document.querySelector('ngb-modal-window') === null
        const control = mayTakeKeyboard ? this.control?.nativeElement ?? null : null
        if (control === this.focused) {
            return
        }
        this.focused = control
        // From a timer, because the terminal takes the keyboard from one when its tab comes to the front
        setTimeout(() => {
            if (control && control === this.focused) {
                this.focusedAt = performance.now()
                control.focus()
            }
        }, 0)
    }

    ngOnDestroy (): void {
        this.states?.unsubscribe()
        if (this.countdown !== null) {
            clearInterval(this.countdown)
        }
        this.pin = ''
        // The tab ends the login when it closes. The panel only goes away, so nothing is cancelled here.
        // The tab answers done by giving the keyboard to its terminal, which a tab in the background must not take
        if (this.tabHasFocus) {
            this.done.emit()
        }
    }

    pinChanged (pin: string): void {
        // Nobody starts on a PIN within half a second of the field taking the keyboard. That was typed for something
        // else, and sending it would use up one of the key's few attempts
        const early = performance.now() - this.focusedAt < TYPED_AHEAD_MS
        this.typedAhead = early || this.typedAhead && this.pin !== ''
        this.pin = pin
    }

    /** The hotkeys listen on the document and keep every key they hear, so a PIN must not get that far. */
    keepFromHotkeys (event: KeyboardEvent): void {
        if (event.key.length === 1 && !event.ctrlKey && !event.altKey && !event.metaKey) {
            event.stopPropagation()
        }
    }

    sendPin (): void {
        this.refusal = this.typedAhead ? 'typed-ahead' : this.prompt.submitPin(this.pin)
        this.typedAhead = false
        this.pin = ''
    }

    tryAgain (): void {
        this.prompt.tryAgain()
    }

    skip (): void {
        this.prompt.skip()
    }

    @HostListener('keydown.escape')
    cancel (): void {
        this.prompt.cancel()
    }

    private follow (): void {
        const prompt = this.prompt
        this.states?.unsubscribe()
        this.followed = prompt
        this.pin = ''
        this.refusal = null
        this.updateCountdown()
        this.noticeIfAway(prompt, prompt.state)
        this.states = prompt.state$.subscribe(state => this.noticeIfAway(prompt, state))
    }

    private updateCountdown (): void {
        this.secondsLeft = Math.max(0, Math.ceil((this.prompt.info.deadline - Date.now()) / 1000))
    }

    private noticeIfAway (prompt: SecurityKeyPrompt, state: SecurityKeyPromptState): void {
        const needsUser = state.kind === 'touch' || state.kind === 'pin' || state.kind === 'absent' || state.kind === 'no-answer'
        if (!needsUser || this.tabHasFocus || noticed.has(prompt)) {
            return
        }
        noticed.add(prompt)
        const { user, host } = prompt.info
        this.notifications.info(this.translate.instant(_('Security key needed for {user}@{host}'), { user, host }))
    }
}
