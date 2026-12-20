package service

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/smtp"
	"net/url"
	"strings"
	"time"

	"github.com/kyle-233/go-auth-new/config"
)

type EmailService struct {
	cfg *config.Config
}

func NewEmailService(cfg *config.Config) *EmailService {
	return &EmailService{
		cfg: cfg,
	}
}

func (s *EmailService) Send(
	to string,
	subject string,
	body string,
) error {
	cfg := s.cfg

	// 检查 SMTP 配置
	if cfg.SMTPHost == "" ||
		cfg.SMTPPort == "" ||
		cfg.SMTPUsername == "" ||
		cfg.SMTPPassword == "" ||
		cfg.SMTPFrom == "" {
		return fmt.Errorf("smtp configuration is incomplete")
	}

	// 创建邮件内容
	message := strings.Join([]string{
		"From: " + cfg.SMTPFrom,
		"To: " + to,
		"Subject: " + subject,
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=UTF-8",
		"",
		body,
	}, "\r\n")

	address := net.JoinHostPort(
		cfg.SMTPHost,
		cfg.SMTPPort,
	)

	auth := smtp.PlainAuth(
		"",
		cfg.SMTPUsername,
		cfg.SMTPPassword,
		cfg.SMTPHost,
	)

	// 连接 SMTP
	conn, err := net.DialTimeout(
		"tcp",
		address,
		10*time.Second,
	)
	if err != nil {
		return fmt.Errorf("connect smtp failed: %w", err)
	}
	defer conn.Close()

	client, err := smtp.NewClient(conn, cfg.SMTPHost)
	if err != nil {
		return fmt.Errorf("create smtp client failed: %w", err)
	}
	defer client.Close()

	// STARTTLS
	if ok, _ := client.Extension("STARTTLS"); ok {
		tlsConfig := &tls.Config{
			ServerName: cfg.SMTPHost,
			MinVersion: tls.VersionTLS12,
		}

		if err := client.StartTLS(tlsConfig); err != nil {
			return fmt.Errorf("start tls failed: %w", err)
		}
	} else {
		return fmt.Errorf("smtp server does not support STARTTLS")
	}

	// SMTP 身份验证
	if err := client.Auth(auth); err != nil {
		return fmt.Errorf("smtp authentication failed: %w", err)
	}

	// 发件人
	if err := client.Mail(cfg.SMTPFrom); err != nil {
		return fmt.Errorf("set mail from failed: %w", err)
	}

	// 收件人
	if err := client.Rcpt(to); err != nil {
		return fmt.Errorf("set mail recipient failed: %w", err)
	}

	// 邮件正文
	writer, err := client.Data()
	if err != nil {
		return fmt.Errorf("create mail data failed: %w", err)
	}

	if _, err := writer.Write([]byte(message)); err != nil {
		writer.Close()
		return fmt.Errorf("write mail failed: %w", err)
	}

	if err := writer.Close(); err != nil {
		return fmt.Errorf("send mail failed: %w", err)
	}

	return client.Quit()
}

func (s *EmailService) SendVerificationEmail(
	to string,
	token string,
) error {
	verifyURL := s.cfg.EmailVerificationURL

	separator := "?"
	if strings.Contains(verifyURL, "?") {
		separator = "&"
	}

	link := verifyURL + separator + "token=" +
		url.QueryEscape(token)

	subject := "Verify Your Email Address"

	body := fmt.Sprintf(
		`Hello,

Please click the link below to verify your email address:

%s

This link will expire in %s.

If you did not create this account, please ignore this email.

Best regards,
Go Auth Team`,
		link,
		s.cfg.EmailVerificationExpire,
	)

	return s.Send(to, subject, body)
}
