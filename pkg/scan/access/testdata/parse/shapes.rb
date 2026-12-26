class OrdersController < ApplicationController
  before_action :find_order, only: [:show, :update]
  rescue_from ActiveRecord::RecordNotFound, with: :missing

  def show
    return head :forbidden unless @order.user_id == current_user&.id
    render json: @order, status: :ok
  end

  def update(name = nil, *rest, key:, **opts, &block)
    @order.update!(params.require(:order).permit(:title, tags: []))
    names = @order.rows.map { |r| "#{r.id}: #{r.name}" }.join(', ')
    if names.empty? && !rest.any?
      flash[:notice] = 'none'
    elsif names =~ /a+/
      raise ArgumentError, "bad"
    else
      Order.transaction do
        @order.lock!
      end
    end
  rescue StandardError => e
    logger.error e
  ensure
    done
  end

  private

  def find_order = @order = Order.find(params[:id])
end
