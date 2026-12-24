def notifications(request):
    """Number of unread notifications for the logged-in user (shown in the top bar)."""
    if request.user.is_authenticated:
        return {"unread_count": request.user.notifications.filter(is_read=False).count()}
    return {}
