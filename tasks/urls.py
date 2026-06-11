from django.urls import path
from . import views

urlpatterns = [
    path('traffic/', views.traffic_monitor, name='traffic_monitor'),
    path('filter_admin/', views.filter_admin, name='filter_admin'),
    path('api/stats/', views.get_stats, name='get_stats'),
    path('set_threshold/', views.set_threshold, name='set_threshold'),
    path('add_blacklist/', views.add_blacklist, name='add_blacklist'),
    path('remove_blacklist/', views.remove_blacklist, name='remove_blacklist'),
]