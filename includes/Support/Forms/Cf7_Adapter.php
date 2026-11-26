<?php
/**
 * Contact Form 7, with Flamingo for its entries.
 *
 * Contact Form 7 keeps no entries of its own; Flamingo (by the same author)
 * stores each submission as a `flamingo_inbound` post in a channel term the
 * form names in its `_flamingo` post meta. Without Flamingo — or for a form
 * with the `do_not_store` setting — `entries` is null: "cannot see".
 *
 * A test goes through `WPCF7_ContactForm::submit()`, the same call Contact
 * Form 7's own REST endpoint makes for a visitor: it reads `$_POST`, runs
 * the form's validation, spam checks and acceptance, sends the form's mail
 * templates through `wp_mail()` and fires `wpcf7_submit`, on which Flamingo
 * stores the entry and reports its id through `wpcf7_after_flamingo`.
 * Contact Form 7 checks its nonce only for signed-in visitors, and this
 * request is signed in as nobody, so nothing is skipped. A form protected
 * by reCAPTCHA, Turnstile, a quiz or a CAPTCHA image is never submitted —
 * those exist to tell a person from a program, and the answer here is
 * `captcha`.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support\Forms;

defined( 'ABSPATH' ) || exit;

/**
 * Contact Form 7 (+ Flamingo).
 */
class Cf7_Adapter extends Form_Adapter {

	/** Field types this can fill. Any other *required* field rules a test out. */
	const FILLABLE = array( 'text', 'email', 'url', 'tel', 'number', 'range', 'date', 'textarea', 'select', 'checkbox', 'radio', 'acceptance' );

	/** Field types that never take input. */
	const INERT = array( 'submit', 'response', 'count', 'hidden', 'reflection' );

	/** Field types that exist to stop a program. */
	const CHALLENGES = array( 'quiz', 'captchac', 'captchar', 'turnstile', 'recaptcha' );

	/**
	 * Flamingo's ids from the last submission (`wpcf7_after_flamingo`).
	 *
	 * @var array
	 */
	private $flamingo = array();

	/**
	 * Plugin id.
	 *
	 * @return string
	 */
	public function id() {
		return 'contact-form-7';
	}

	/**
	 * Whether Contact Form 7 is loaded.
	 *
	 * @return bool
	 */
	public function available() {
		return class_exists( '\WPCF7_ContactForm' ) && function_exists( 'wpcf7_contact_form' );
	}

	/**
	 * Version.
	 *
	 * @return string
	 */
	public function version() {
		return defined( 'WPCF7_VERSION' ) ? (string) WPCF7_VERSION : '';
	}

	/**
	 * Entries exist only with Flamingo.
	 *
	 * @return bool
	 */
	public function keeps_entries() {
		return class_exists( '\Flamingo_Inbound_Message' );
	}

	/**
	 * Tests are supported.
	 *
	 * @return bool
	 */
	public function supports_test() {
		return true;
	}

	/**
	 * The forms.
	 *
	 * @param int $limit Most forms.
	 * @return array
	 */
	public function forms( $limit ) {
		$out   = array();
		$forms = \WPCF7_ContactForm::find(
			array(
				'posts_per_page' => (int) $limit,
				'post_status'    => 'publish',
			)
		);
		foreach ( (array) $forms as $form ) {
			$out[] = $this->describe( $form );
		}
		return $out;
	}

	/**
	 * One form by id.
	 *
	 * @param string $form_id Form id.
	 * @return \WPCF7_ContactForm|null
	 */
	public function find( $form_id ) {
		$post = get_post( (int) $form_id );
		if ( ! $post || 'wpcf7_contact_form' !== $post->post_type || 'publish' !== $post->post_status ) {
			return null;
		}
		$form = wpcf7_contact_form( $post->ID );
		return $form ? $form : null;
	}

	/**
	 * The report item.
	 *
	 * @param \WPCF7_ContactForm $form Form.
	 * @return array
	 */
	public function describe( $form ) {
		$tags          = (array) $form->scan_form_tags();
		$transactional = false;
		$reason        = '';

		foreach ( $tags as $tag ) {
			$base = (string) $tag->basetype;
			if ( 'stripe' === $base ) {
				$transactional = true;
			} elseif ( in_array( $base, self::CHALLENGES, true ) ) {
				$reason = 'captcha';
			} elseif ( '' === $reason && $tag->is_required() && ! in_array( $base, self::FILLABLE, true ) && ! in_array( $base, self::INERT, true ) ) {
				$reason = 'unsupported_field';
			}
		}
		if ( '' === $reason || 'unsupported_field' === $reason ) {
			if ( self::service_active( '\WPCF7_RECAPTCHA' ) || self::service_active( '\WPCF7_Turnstile' ) ) {
				$reason = 'captcha';
			}
		}
		if ( '' === $reason && $form->is_true( 'subscribers_only' ) ) {
			$reason = 'login_required';
		}
		if ( '' === $reason && $form->in_demo_mode() ) {
			// Demo mode sends no mail and stores nothing: a "test" would prove
			// only that validation runs.
			$reason = 'demo_mode';
		}

		return $this->item( $form->id(), $form->title(), $this->entries( $form ), $transactional, $reason );
	}

	/**
	 * Flamingo's counts for one form, or null when it keeps none we can read.
	 *
	 * @param \WPCF7_ContactForm $form Form.
	 * @return array|null
	 */
	private function entries( $form ) {
		if ( ! $this->keeps_entries() || $form->is_true( 'do_not_store' ) ) {
			return null;
		}
		$meta    = get_post_meta( $form->id(), '_flamingo', true );
		$channel = is_array( $meta ) && isset( $meta['channel'] ) ? (int) $meta['channel'] : 0;
		if ( $channel <= 0 ) {
			// Flamingo names the channel on the form's first stored
			// submission, so a form without one has never stored any.
			return array(
				'total'   => 0,
				'last_at' => null,
				'd7'      => 0,
				'd30'     => 0,
			);
		}
		global $wpdb;
		return self::stats(
			"FROM {$wpdb->posts} p INNER JOIN {$wpdb->term_relationships} tr ON tr.object_id = p.ID INNER JOIN {$wpdb->term_taxonomy} tt ON tt.term_taxonomy_id = tr.term_taxonomy_id WHERE p.post_type = 'flamingo_inbound' AND p.post_status = 'publish' AND tt.taxonomy = 'flamingo_inbound_channel' AND tt.term_id = %d",
			array( $channel ),
			'p.post_date_gmt',
			true
		);
	}

	/**
	 * Submit the synthetic entry through Contact Form 7.
	 *
	 * @param \WPCF7_ContactForm $form Form.
	 * @param array              $ctx  Synthetic values.
	 * @return array
	 */
	public function submit( $form, array $ctx ) {
		$post = array();
		foreach ( (array) $form->scan_form_tags() as $tag ) {
			if ( '' === (string) $tag->name ) {
				continue;
			}
			$value = self::value_for( $tag, $ctx );
			if ( null !== $value ) {
				$post[ $tag->name ] = $value;
			}
		}

		$this->flamingo = array();
		$capture        = array( $this, 'capture_flamingo' );
		add_action( 'wpcf7_after_flamingo', $capture, 10, 1 );
		try {
			$result = self::with_post(
				$post,
				function () use ( $form ) {
					return $form->submit();
				}
			);
		} finally {
			remove_action( 'wpcf7_after_flamingo', $capture, 10 );
		}

		$status   = is_array( $result ) && isset( $result['status'] ) ? (string) $result['status'] : '';
		$entry_id = isset( $this->flamingo['flamingo_inbound_id'] ) ? (int) $this->flamingo['flamingo_inbound_id'] : null;
		$known    = $this->keeps_entries() && ! $form->is_true( 'do_not_store' );
		$cleanup  = array( 'contact_id' => isset( $this->flamingo['flamingo_contact_id'] ) ? (int) $this->flamingo['flamingo_contact_id'] : 0 );

		switch ( $status ) {
			case 'mail_sent':
				return self::result( 'passed', $status, $entry_id, $known, array(), $cleanup );
			case 'mail_failed':
				return self::result( 'mail_failed', $status, $entry_id, $known, array(), $cleanup );
			case 'validation_failed':
			case 'acceptance_missing':
				$fields = isset( $result['invalid_fields'] ) && is_array( $result['invalid_fields'] ) ? array_keys( $result['invalid_fields'] ) : array();
				return self::result( 'validation_failed', $status, $entry_id, $known, $fields, $cleanup );
			case 'spam':
				return self::result( self::spam_by_challenge() ? 'captcha' : 'spam', $status, $entry_id, $known, array(), $cleanup );
			default:
				// `aborted` (a `wpcf7_before_send_mail` callback stopped it),
				// `error` (subscribers only) or anything newer.
				return self::result( 'plugin_rejected', '' !== $status ? $status : 'unknown', $entry_id, $known, array(), $cleanup );
		}
	}

	/**
	 * `wpcf7_after_flamingo` callback: keep Flamingo's ids.
	 *
	 * @param mixed $result Contact Form 7's result with Flamingo's ids.
	 * @return void
	 */
	public function capture_flamingo( $result ) {
		if ( is_array( $result ) ) {
			$this->flamingo = array(
				'flamingo_inbound_id' => isset( $result['flamingo_inbound_id'] ) ? (int) $result['flamingo_inbound_id'] : 0,
				'flamingo_contact_id' => isset( $result['flamingo_contact_id'] ) ? (int) $result['flamingo_contact_id'] : 0,
			);
		}
	}

	/**
	 * Delete the Flamingo entry, and the address-book contact Flamingo made
	 * for the probe address (only if it is that address).
	 *
	 * @param \WPCF7_ContactForm $form     Form.
	 * @param int                $entry_id Flamingo inbound post id.
	 * @param array              $result   `submit()` result.
	 * @param array              $ctx      Synthetic values.
	 * @return bool
	 */
	public function delete_entry( $form, $entry_id, array $result, array $ctx ) {
		unset( $form );
		$post = get_post( (int) $entry_id );
		if ( ! $post || 'flamingo_inbound' !== $post->post_type ) {
			return false;
		}
		$deleted = (bool) wp_delete_post( $post->ID, true );

		$contact_id = isset( $result['cleanup']['contact_id'] ) ? (int) $result['cleanup']['contact_id'] : 0;
		if ( $contact_id > 0 ) {
			$contact = get_post( $contact_id );
			$email   = $contact ? strtolower( (string) get_post_meta( $contact_id, '_email', true ) ) : '';
			if ( $contact && 'flamingo_contact' === $contact->post_type && '' !== $email && strtolower( (string) $ctx['to'] ) === $email ) {
				wp_delete_post( $contact_id, true );
			}
		}
		return $deleted;
	}

	/**
	 * The synthetic value for one form tag, or null to leave it out.
	 *
	 * @param \WPCF7_FormTag $tag Tag.
	 * @param array          $ctx Synthetic values.
	 * @return string|array|null
	 */
	private static function value_for( $tag, array $ctx ) {
		$values = array_values( array_filter( array_map( 'strval', (array) $tag->values ), 'strlen' ) );
		switch ( (string) $tag->basetype ) {
			case 'email':
				return $ctx['to'];
			case 'url':
				return home_url( '/' );
			case 'tel':
				return '0000000000';
			case 'number':
			case 'range':
				$min = self::option_number( $tag, 'min' );
				return null !== $min ? (string) $min : '1';
			case 'date':
				$min = self::option_value( $tag, 'min' );
				return ( null !== $min && preg_match( '/^\d{4}-\d{2}-\d{2}$/', $min ) ) ? $min : gmdate( 'Y-m-d' );
			case 'textarea':
				return self::clip( $ctx['message'], self::option_number( $tag, 'maxlength' ) );
			case 'text':
				return self::clip( $ctx['name'], self::option_number( $tag, 'maxlength' ) );
			case 'select':
				if ( $tag->has_option( 'first_as_label' ) ) {
					array_shift( $values );
				}
				return isset( $values[0] ) ? $values[0] : null;
			case 'radio':
				return isset( $values[0] ) ? $values[0] : null;
			case 'checkbox':
				return isset( $values[0] ) ? array( $values[0] ) : null;
			case 'acceptance':
				return '1';
			default:
				return null;
		}
	}

	/**
	 * A numeric `name:N` option.
	 *
	 * @param \WPCF7_FormTag $tag  Tag.
	 * @param string         $name Option name.
	 * @return int|null
	 */
	private static function option_number( $tag, $name ) {
		$value = self::option_value( $tag, $name );
		return ( null !== $value && is_numeric( $value ) ) ? (int) $value : null;
	}

	/**
	 * A `name:value` option.
	 *
	 * @param \WPCF7_FormTag $tag  Tag.
	 * @param string         $name Option name.
	 * @return string|null
	 */
	private static function option_value( $tag, $name ) {
		foreach ( (array) $tag->options as $option ) {
			$option = (string) $option;
			if ( 0 === strpos( $option, $name . ':' ) ) {
				return substr( $option, strlen( $name ) + 1 );
			}
		}
		return null;
	}

	/**
	 * Whether one of Contact Form 7's challenge services is configured.
	 *
	 * @param string $class_name Service class.
	 * @return bool
	 */
	private static function service_active( $class_name ) {
		if ( ! class_exists( $class_name ) || ! method_exists( $class_name, 'get_instance' ) ) {
			return false;
		}
		$service = call_user_func( array( $class_name, 'get_instance' ) );
		return is_object( $service ) && method_exists( $service, 'is_active' ) && $service->is_active();
	}

	/**
	 * Whether the spam verdict came from a challenge service.
	 *
	 * @return bool
	 */
	private static function spam_by_challenge() {
		if ( ! class_exists( '\WPCF7_Submission' ) ) {
			return false;
		}
		$submission = \WPCF7_Submission::get_instance();
		if ( ! $submission || ! method_exists( $submission, 'get_spam_log' ) ) {
			return false;
		}
		foreach ( (array) $submission->get_spam_log() as $entry ) {
			$agent = is_array( $entry ) && isset( $entry['agent'] ) ? strtolower( (string) $entry['agent'] ) : '';
			if ( in_array( $agent, array( 'recaptcha', 'turnstile' ), true ) ) {
				return true;
			}
		}
		return false;
	}
}
