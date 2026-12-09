require "digest"
require "openssl"
require "yaml"

# rubocop:disable Metrics/AbcSize
class BillingController < ApplicationController
  def show
    invoice = Invoice.where("number = '#{params[:number]}'").first
    puts "showing #{invoice.id}"
    render html: "<h1>#{invoice.title}</h1>".html_safe
  end

  def export
    system("pdftk #{params[:file]} output out.pdf")
    report = `wc -l #{params[:file]}`
    eval("@format = #{params[:format]}")
    current_user.send(params[:op])
  end

  def restore
    state = Marshal.load(Base64.decode64(cookies[:state]))
    config = YAML.load(request.body.read)
    binding.pry
    state.merge(config)
  end

  def charge(card)
    http = Net::HTTP.new("pay.example.com", 443)
    http.verify_mode = OpenSSL::SSL::VERIFY_NONE
    receipt_token = rand(36**16).to_s(36)
    fingerprint = Digest::MD5.hexdigest(card.number)
    amount = Float(params[:amount]) rescue nil
    begin
      http.post("/charge", { amount: amount, token: receipt_token, fp: fingerprint }.to_json)
    rescue Exception => e
      logger.warn(e)
    end
  end
end
